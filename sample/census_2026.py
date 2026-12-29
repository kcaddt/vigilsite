"""Exhaustive full-calendar-year national ICPE APMD census pipeline for VigilSite.

One-off, resumable discovery CLI that inventories and extracts French ICPE
formal notices (APMD) across all Autorisation (A) and Enregistrement (E) sites
on API Georisques v1 without sampling bias, outputting strictly anonymized
aggregated CSV and JSON tables (zero operator names, zero SIRETs, zero PII).

Stages (each independently resumable under ``--data-dir``, which is gitignored):
1. ``--dry-run``: Paginates API Georisques v1 (``page_size=10``, ``Connection: close``),
   records metadata-only counts for all enforcement acts in ``--year``, writes
   deduplicated ``manifest.jsonl`` for APMD acts, and reports exact projected OCR cost
   without downloading PDFs or calling Gemini.
2. ``--fetch-and-probe``: Downloads unique APMD PDFs at ``<= 1 req/s``, measures page
   count and ``is_readable_native_text`` (catching corrupted ToUnicode CMaps), and
   optionally queries API Georisques v2 for Arretify ``text/html`` availability.
3. ``--extract --max-cost-usd <cap>``: Reuses cached extractions from prior sample
   files and resumes ``extractions.jsonl``, enforcing a hard spend cap before each
   Gemini API call and stripping incidental PII.
4. ``--aggregate``: Emits 5 single-grain tidy UTF-8 (no BOM, LF) CSVs and 1 JSON
   summary under ``--out-dir``, leaving ``sample_250.json`` and the interactive
   homepage storefront untouched.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from enrich_history import is_readable_native_text
from extract_sample import (
    DEFAULT_GEMINI_ENDPOINT,
    DEFAULT_GEMINI_MODEL,
    VALID_CATEGORIES,
    VALID_SEVERITIES,
    GeminiExtractionError,
    _extract_native_pdf_text,
    build_gemini_request_payload,
    call_gemini_api_with_usage,
    load_api_key,
    strip_pii,
)
from probe_and_fetch import (
    GEORISQUES_V1_URL,
    USER_AGENT,
    PdfInspectionError,
    UpstreamApiError,
    _http_get_json,
    _normalize_regime,
    classify_act_type,
    download_pdf,
    inspect_pdf,
    parse_georisques_date,
    validate_pdf_url,
)

GEORISQUES_V2_DOCS_URL = (
    "https://georisques.gouv.fr/api/v2/installations_classees/{code_aiot}/documents"
)
DEFAULT_REGIMES: tuple[str, ...] = ("A", "E")
DEFAULT_PAGE_SIZE = 10
DEFAULT_MIN_REQUEST_INTERVAL_S = 0.25
DEFAULT_PDF_INTERVAL_S = 1.05
# Measured sample_250.json Vertex Express gemini-3.5-flash (thinkingBudget=256) rate.
DEFAULT_ON_DEMAND_USD_PER_PDF = 0.0101
DEFAULT_BATCH_USD_PER_PDF = 0.00505
DEFAULT_THINKING_BUDGET = 256
MIN_DEPARTMENT_AGGREGATE_SITES = 6
MAX_EXTRACTION_PDF_BYTES = 15 * 1024 * 1024
MAX_EXTRACTION_PDF_PAGES = 40
CHECKPOINT_PAGE_INTERVAL = 25

DROM_DEPT_PREFIXES: tuple[str, ...] = ("971", "972", "973", "974", "976")
_SIRET_RE = re.compile(r"^\d{14}$")
_AIOT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_APMD_TOKEN_RE = re.compile(r"(?<![a-z0-9])(apmd|med)(?![a-z0-9])")
_RUBRIQUE_CODE_RE = re.compile(r"^\d{4}")
_TIDY_COL_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_FOURTEEN_DIGIT_RE = re.compile(r"\b\d{14}\b")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

ENFORCEMENT_KINDS: tuple[str, ...] = (
    "APMD",
    "LEVEE",
    "SANCTION",
    "URGENCE",
    "CONSERVATOIRE",
)
DIGEST_ELIGIBLE_KINDS: frozenset[str] = frozenset({"APMD", "URGENCE", "SANCTION", "CONSERVATOIRE"})

# Exact 10-enum parity with sandbox/data/datagouv/barometre_icpe_2026_categories_nc.csv.
CATEGORY_LABELS_FR: dict[str, tuple[str, str]] = {
    "FIRE_SAFETY_SPRINKLER": ("Sécurité incendie et sprinklage", "FIRE"),
    "OTHER": (
        "Autres prescriptions techniques (POI, ESP, électricité/foudre, carrières, ATEX)",
        "AUTRES_TECHNIQUES",
    ),
    "ADMINISTRATIVE_DECLARATION": ("Régularisation et déclarations", "ADMIN"),
    "RETENTION_CONTAINMENT": ("Rétention et confinement des eaux", "FIRE"),
    "WATER_DISCHARGE_VLE": ("Rejets aqueux et VLE eau", "WATER_AIR"),
    "WASTE_MANAGEMENT": ("Gestion et traçabilité des déchets", "WASTE"),
    "UNLABELED_OR_ILLEGAL_STORAGE": ("Stockage non conforme ou illégal", "WASTE"),
    "AIR_EMISSIONS_VLE": ("Émissions atmosphériques et VLE air", "WATER_AIR"),
    "NOISE_NUISANCE": ("Nuisances sonores et émergences", "ADMIN"),
    "PFAS_HAZARDOUS_SUBSTANCES": ("PFAS et substances dangereuses", "WATER_AIR"),
}

# Exact 6-bucket parity with sandbox/data/datagouv/barometre_icpe_2026_delais_nc.csv.
DEADLINE_BUCKETS: tuple[tuple[str, str], ...] = (
    ("LE_1M", "Immédiat à 1 mois (délai exprimé en mois)"),
    ("2_3M", "2 à 3 mois (délai exprimé en mois)"),
    ("4_6M", "4 à 6 mois (délai exprimé en mois)"),
    ("7_12M", "7 à 12 mois (délai exprimé en mois)"),
    ("GT_12M", "Plus de 12 mois (délai exprimé en mois)"),
    ("UNSPECIFIED", "Date calendaire fixe ou non précisé (hors délais exprimés en mois)"),
)

DEFAULT_DATA_DIR = Path("data/census_2026")
DEFAULT_OUT_DIR = Path("sample/sandbox/data/datagouv_2026")
DEFAULT_SAMPLE_CACHE_PATHS: tuple[Path, ...] = (
    Path("data/sample.json"),
    Path("sample/sandbox/data/sample_250.json"),
)


class CensusError(Exception):
    """Raised when census input files, upstream API calls, or exports are invalid."""


class CostLimitExceededError(CensusError):
    """Raised before launching a Gemini API call that would exceed --max-cost-usd."""


@dataclass(frozen=True)
class CensusDocument:
    """Normalized, name-free metadata for a single in-year APMD document."""

    site_id: str
    regime: str
    siret: str | None
    siren: str | None
    department_code: str
    is_metropolitan: bool
    is_seveso: bool
    seveso_status: str
    is_ied: bool
    priorite_nationale: bool
    rubriques: tuple[str, ...]
    document_id: str
    nom_fichier: str
    type_fichier: str
    enforcement_kind: str
    act_type: str
    act_date: str
    url: str
    georisques_date_maj: str | None
    site_has_later_lifting: bool
    site_has_later_sanction: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize document to a JSON-compatible dictionary."""
        data = asdict(self)
        data["rubriques"] = list(self.rubriques)
        return data


@dataclass(frozen=True)
class DigestCandidate:
    """Internal gitignored enforcement record for weekly founder outreach triage."""

    site_id: str
    regime: str
    siret: str | None
    siren: str | None
    establishment_name: str | None
    municipality: str | None
    department_code: str
    is_metropolitan: bool
    is_seveso: bool
    seveso_status: str
    is_ied: bool
    priorite_nationale: bool
    rubriques: tuple[str, ...]
    document_id: str
    nom_fichier: str
    type_fichier: str
    enforcement_kind: str
    act_type: str
    act_date: str
    url: str
    georisques_date_maj: str | None
    site_has_later_lifting: bool
    site_has_later_sanction: bool
    recent_inspections: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize candidate to a JSON-compatible dictionary."""
        data = asdict(self)
        data["rubriques"] = list(self.rubriques)
        data["recent_inspections"] = [list(pair) for pair in self.recent_inspections]
        return data


@dataclass(frozen=True)
class DryRunSummary:
    """Metadata-only summary emitted by ``--dry-run`` prior to downloading or OCR."""

    year: int
    snapshot_date: str
    regimes: tuple[str, ...]
    total_sites_scanned: int
    metro_sites_scanned: int
    drom_sites_scanned: int
    sites_with_siret_14: int
    apmd_total: int
    apmd_cached: int
    apmd_net_new: int
    apmd_unique_sites: int
    enforcement_counts: dict[str, int]
    estimated_on_demand_usd: float
    estimated_batch_usd: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary to a JSON-compatible dictionary."""
        data = asdict(self)
        data["regimes"] = list(self.regimes)
        return data


def _fold_ascii(text: str) -> str:
    """Fold accented French strings to lowercase ASCII for token matching."""
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()


def _pct(numerator: int, denominator: int, digits: int = 1) -> float:
    """Compute a safe rounded percentage returning 0.0 when denominator is zero."""
    if denominator <= 0:
        return 0.0
    return round((numerator / denominator) * 100.0, digits)


def classify_enforcement_kind(doc_type: str, filename: str) -> str:
    """Classify a Georisques document into a fine-grained enforcement category.

    Evaluates lifting, emergency, conservatory, and sanction orders before APMD so
    labels such as ``AP levee de mise en demeure`` are never miscounted as APMDs.

    Args:
        doc_type: Upstream ``typeFichier`` label.
        filename: Upstream ``nomFichier`` label.

    Returns:
        One of ``APMD``, ``LEVEE``, ``SANCTION``, ``URGENCE``, ``CONSERVATOIRE``,
        or ``NON_ENFORCEMENT``.
    """
    haystack = _fold_ascii(f"{doc_type} {filename}")
    if any(token in haystack for token in ("levee", "abrogation")):
        return "LEVEE"
    if "urgence" in haystack:
        return "URGENCE"
    if "conservatoire" in haystack:
        return "CONSERVATOIRE"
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
        return "SANCTION"
    if "mise en demeure" in haystack or _APMD_TOKEN_RE.search(haystack):
        return "APMD"
    return "NON_ENFORCEMENT"


def is_in_calendar_year(iso_date: str | None, year: int) -> bool:
    """Return True when ``iso_date`` is a valid ISO date inside ``year`` inclusive.

    Args:
        iso_date: Normalized ``YYYY-MM-DD`` string or None.
        year: Target calendar year (e.g. ``2026``).

    Returns:
        True iff ``iso_date`` parses as a real calendar date with ``parsed.year == year``.
    """
    if not iso_date or not _ISO_DATE_RE.match(iso_date):
        return False
    try:
        parsed = date.fromisoformat(iso_date)
    except ValueError:
        return False
    return parsed.year == year


def extract_department_code(site: dict[str, Any]) -> tuple[str, bool]:
    """Derive ``(department_code, is_metropolitan)`` from INSEE or postal code.

    Args:
        site: Raw API Georisques v1 site object.

    Returns:
        Tuple of 2- or 3-character department code (or ``"UNKNOWN"``) and boolean
        flag indicating Metropolitan France (``False`` for DROM ``971``-``976``).
    """
    insee = str(site.get("codeInsee") or "").strip().upper()
    postal = str(site.get("codePostal") or "").strip()

    for code in (insee, postal):
        if code.startswith(DROM_DEPT_PREFIXES) and len(code) >= 3:
            return code[:3], False
    if insee.startswith(("2A", "2B")):
        return insee[:2], True
    if len(postal) == 5 and postal.isdigit():
        if postal.startswith("20"):
            return ("2A", True) if int(postal) < 20200 else ("2B", True)
        return postal[:2], True
    if len(insee) >= 2 and insee[:2].isdigit():
        return insee[:2], True
    return "UNKNOWN", True


def _normalize_seveso(raw: str | None) -> tuple[bool, str]:
    """Map raw Georisques Seveso label to ``(is_seveso, enum_label)``."""
    folded = _fold_ascii(str(raw or ""))
    if "haut" in folded:
        return True, "SEUIL_HAUT"
    if "bas" in folded:
        return True, "SEUIL_BAS"
    return False, "NON_SEVESO"


def _extract_rubrique_codes(site: dict[str, Any]) -> tuple[str, ...]:
    """Return sorted unique 4-digit ICPE rubrique codes declared on a site."""
    codes: set[str] = set()
    for entry in site.get("rubriques") or []:
        if not isinstance(entry, dict):
            continue
        raw = str(entry.get("numeroRubrique") or entry.get("rubrique") or "").strip()
        match = _RUBRIQUE_CODE_RE.match(raw)
        if match:
            codes.add(match.group(0))
    return tuple(sorted(codes))


def _valid_siret(raw: Any) -> str | None:
    """Return a 14-digit SIRET string when formatted cleanly, else None."""
    cleaned = str(raw or "").strip().replace(" ", "")
    return cleaned if _SIRET_RE.match(cleaned) else None


def collect_site_enforcement_docs(
    site: dict[str, Any],
    year: int,
    regime_hint: str = "",
) -> tuple[list[CensusDocument], dict[str, int]]:
    """Extract in-year APMD documents and enforcement counts for one site.

    Only ``documentsHorsInspection`` is inspected so routine inspection reports are
    never confused with prefectural enforcement orders. Non-HTTPS or off-host URLs
    are skipped defensively.

    Args:
        site: Raw API Georisques v1 site object.
        year: Target calendar year.
        regime_hint: Query regime fallback (``"A"`` or ``"E"``) when absent on site.

    Returns:
        Tuple of ``(apmd_documents, in_year_enforcement_counts)``.
    """
    site_id = str(site.get("codeAIOT") or "").strip()
    if not site_id:
        return [], {}

    raw_docs = site.get("documentsHorsInspection") or []
    parsed_docs: list[tuple[dict[str, Any], str, str | None, str]] = []
    lifting_dates: list[str] = []
    sanction_dates: list[str] = []
    counts: Counter[str] = Counter()

    for doc in raw_docs:
        if not isinstance(doc, dict):
            continue
        raw_url = str(doc.get("urlFichier") or "").strip()
        if not raw_url:
            continue
        try:
            url = validate_pdf_url(raw_url)
        except UpstreamApiError:
            continue
        doc_type = str(doc.get("typeFichier") or "")
        filename = str(doc.get("nomFichier") or "")
        kind = classify_enforcement_kind(doc_type, filename)
        act_date = parse_georisques_date(doc.get("dateFichier"))
        if kind == "LEVEE" and act_date:
            lifting_dates.append(act_date)
        elif kind == "SANCTION" and act_date:
            sanction_dates.append(act_date)
        if kind != "NON_ENFORCEMENT" and is_in_calendar_year(act_date, year):
            counts[kind] += 1
        parsed_docs.append((doc, kind, act_date, url))

    siret = _valid_siret(site.get("siret"))
    siren = siret[:9] if siret else None
    dept_code, is_metro = extract_department_code(site)
    is_seveso, seveso_status = _normalize_seveso(site.get("statutSeveso"))
    regime_norm = _normalize_regime(str(site.get("regime") or "")) or (
        "AUTORISATION" if regime_hint.upper() == "A" else "ENREGISTREMENT"
    )
    rubriques = _extract_rubrique_codes(site)
    date_maj = parse_georisques_date(site.get("date_maj"))

    apmds: list[CensusDocument] = []
    for doc, kind, act_date, url in parsed_docs:
        if kind != "APMD" or not act_date or not is_in_calendar_year(act_date, year):
            continue
        doc_type = str(doc.get("typeFichier") or "")
        filename = str(doc.get("nomFichier") or "")
        raw_ident = str(doc.get("identifiantFichier") or "").strip()
        doc_id = raw_ident or f"url-{hashlib.sha256(url.encode('utf-8')).hexdigest()[:12]}"
        has_lifting = any(ld >= act_date for ld in lifting_dates)
        has_sanction = any(sd >= act_date for sd in sanction_dates)
        apmds.append(
            CensusDocument(
                site_id=site_id,
                regime=regime_norm,
                siret=siret,
                siren=siren,
                department_code=dept_code,
                is_metropolitan=is_metro,
                is_seveso=is_seveso,
                seveso_status=seveso_status,
                is_ied=bool(site.get("ied")),
                priorite_nationale=bool(site.get("prioriteNationale")),
                rubriques=rubriques,
                document_id=doc_id,
                nom_fichier=filename,
                type_fichier=doc_type,
                enforcement_kind=kind,
                act_type=classify_act_type(doc_type, filename),
                act_date=act_date,
                url=url,
                georisques_date_maj=date_maj,
                site_has_later_lifting=has_lifting,
                site_has_later_sanction=has_sanction,
            )
        )

    return apmds, dict(counts)


def _extract_recent_inspections(
    site: dict[str, Any],
    max_items: int = 2,
) -> tuple[tuple[str, str], ...]:
    """Return up to ``max_items`` newest valid ``(date, url)`` DREAL inspection pairs."""
    pairs: list[tuple[str, str]] = []
    seen_urls: set[str] = set()
    for entry in site.get("inspections") or []:
        if not isinstance(entry, dict):
            continue
        insp_date = parse_georisques_date(entry.get("dateInspection"))
        file_obj = entry.get("fichierInspection")
        raw_url = (
            str(file_obj.get("urlFichier") or "").strip() if isinstance(file_obj, dict) else ""
        )
        if not insp_date or not raw_url:
            continue
        try:
            valid_url = validate_pdf_url(raw_url)
        except UpstreamApiError:
            continue
        if valid_url in seen_urls:
            continue
        seen_urls.add(valid_url)
        pairs.append((insp_date, valid_url))
    pairs.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return tuple(pairs[: max(0, max_items)])


def collect_site_digest_candidates(
    site: dict[str, Any],
    year: int,
    regime_hint: str = "",
    max_recent_inspections: int = 2,
) -> list[DigestCandidate]:
    """Extract in-year enforcement acts eligible for the internal founder digest.

    Captures ``APMD``, ``URGENCE``, ``SANCTION``, and ``CONSERVATOIRE`` acts along
    with corporate establishment metadata and recent DREAL inspection URLs so the
    weekly digest can scan native inspection PDFs without re-crawling Georisques.

    Args:
        site: Raw API Georisques v1 site object.
        year: Target calendar year.
        regime_hint: Query regime fallback (``"A"`` or ``"E"``) when absent on site.
        max_recent_inspections: Maximum newest inspection PDF links attached per site.

    Returns:
        List of ``DigestCandidate`` records for the site.
    """
    site_id = str(site.get("codeAIOT") or "").strip()
    if not site_id:
        return []

    raw_docs = site.get("documentsHorsInspection") or []
    parsed_docs: list[tuple[dict[str, Any], str, str | None, str]] = []
    lifting_dates: list[str] = []
    sanction_dates: list[str] = []

    for doc in raw_docs:
        if not isinstance(doc, dict):
            continue
        raw_url = str(doc.get("urlFichier") or "").strip()
        if not raw_url:
            continue
        try:
            url = validate_pdf_url(raw_url)
        except UpstreamApiError:
            continue
        doc_type = str(doc.get("typeFichier") or "")
        filename = str(doc.get("nomFichier") or "")
        kind = classify_enforcement_kind(doc_type, filename)
        act_date = parse_georisques_date(doc.get("dateFichier"))
        if kind == "LEVEE" and act_date:
            lifting_dates.append(act_date)
        elif kind == "SANCTION" and act_date:
            sanction_dates.append(act_date)
        parsed_docs.append((doc, kind, act_date, url))

    siret = _valid_siret(site.get("siret"))
    siren = siret[:9] if siret else None
    dept_code, is_metro = extract_department_code(site)
    is_seveso, seveso_status = _normalize_seveso(site.get("statutSeveso"))
    regime_norm = _normalize_regime(str(site.get("regime") or "")) or (
        "AUTORISATION" if regime_hint.upper() == "A" else "ENREGISTREMENT"
    )
    rubriques = _extract_rubrique_codes(site)
    date_maj = parse_georisques_date(site.get("date_maj"))
    est_name = str(site.get("raisonSociale") or "").strip() or None
    municipality = str(site.get("commune") or "").strip() or None
    recent_inspections = _extract_recent_inspections(site, max_items=max_recent_inspections)

    candidates: list[DigestCandidate] = []
    for doc, kind, act_date, url in parsed_docs:
        if (
            kind not in DIGEST_ELIGIBLE_KINDS
            or not act_date
            or not is_in_calendar_year(act_date, year)
        ):
            continue
        doc_type = str(doc.get("typeFichier") or "")
        filename = str(doc.get("nomFichier") or "")
        raw_ident = str(doc.get("identifiantFichier") or "").strip()
        doc_id = raw_ident or f"url-{hashlib.sha256(url.encode('utf-8')).hexdigest()[:12]}"
        has_lifting = any(ld >= act_date for ld in lifting_dates)
        has_sanction = any(sd >= act_date for sd in sanction_dates)
        candidates.append(
            DigestCandidate(
                site_id=site_id,
                regime=regime_norm,
                siret=siret,
                siren=siren,
                establishment_name=est_name,
                municipality=municipality,
                department_code=dept_code,
                is_metropolitan=is_metro,
                is_seveso=is_seveso,
                seveso_status=seveso_status,
                is_ied=bool(site.get("ied")),
                priorite_nationale=bool(site.get("prioriteNationale")),
                rubriques=rubriques,
                document_id=doc_id,
                nom_fichier=filename,
                type_fichier=doc_type,
                enforcement_kind=kind,
                act_type=classify_act_type(doc_type, filename),
                act_date=act_date,
                url=url,
                georisques_date_maj=date_maj,
                site_has_later_lifting=has_lifting,
                site_has_later_sanction=has_sanction,
                recent_inspections=recent_inspections,
            )
        )
    return candidates


def deduplicate_digest_candidates(docs: Iterable[DigestCandidate]) -> list[DigestCandidate]:
    """Deduplicate digest candidates by ``(site_id, url)`` preserving first occurrence."""
    seen: set[tuple[str, str]] = set()
    unique: list[DigestCandidate] = []
    for doc in docs:
        key = (doc.site_id, doc.url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(doc)
    return sorted(unique, key=lambda d: (d.act_date, d.site_id, d.url))


def _digest_candidate_from_dict(raw: dict[str, Any]) -> DigestCandidate:
    """Reconstruct a ``DigestCandidate`` from sidecar or legacy manifest JSONL rows."""
    raw_insp = raw.get("recent_inspections") or []
    insp_pairs: list[tuple[str, str]] = []
    for pair in raw_insp:
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            insp_pairs.append((str(pair[0]), str(pair[1])))
    est_raw = raw.get("establishment_name")
    mun_raw = raw.get("municipality")
    return DigestCandidate(
        site_id=str(raw["site_id"]),
        regime=str(raw["regime"]),
        siret=raw.get("siret"),
        siren=raw.get("siren"),
        establishment_name=str(est_raw).strip() if est_raw else None,
        municipality=str(mun_raw).strip() if mun_raw else None,
        department_code=str(raw["department_code"]),
        is_metropolitan=bool(raw["is_metropolitan"]),
        is_seveso=bool(raw["is_seveso"]),
        seveso_status=str(raw["seveso_status"]),
        is_ied=bool(raw["is_ied"]),
        priorite_nationale=bool(raw["priorite_nationale"]),
        rubriques=tuple(str(r) for r in raw.get("rubriques") or []),
        document_id=str(raw["document_id"]),
        nom_fichier=str(raw["nom_fichier"]),
        type_fichier=str(raw["type_fichier"]),
        enforcement_kind=str(raw["enforcement_kind"]),
        act_type=str(raw["act_type"]),
        act_date=str(raw["act_date"]),
        url=str(raw["url"]),
        georisques_date_maj=raw.get("georisques_date_maj"),
        site_has_later_lifting=bool(raw.get("site_has_later_lifting", False)),
        site_has_later_sanction=bool(raw.get("site_has_later_sanction", False)),
        recent_inspections=tuple(insp_pairs),
    )


def deduplicate_documents(docs: Iterable[CensusDocument]) -> list[CensusDocument]:
    """Deduplicate census documents by ``(site_id, url)`` preserving first occurrence."""
    seen: set[tuple[str, str]] = set()
    unique: list[CensusDocument] = []
    for doc in docs:
        key = (doc.site_id, doc.url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(doc)
    return sorted(unique, key=lambda d: (d.act_date, d.site_id, d.url))


def load_existing_sample_cache(paths: Iterable[Path]) -> dict[str, dict[str, Any]]:
    """Index existing verified extraction records by ``source_pdf_url``."""
    cache: dict[str, dict[str, Any]] = {}
    for path in paths:
        if not path.is_file():
            continue
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, list):
            continue
        for item in payload:
            if not isinstance(item, dict):
                continue
            url = str(item.get("source_pdf_url") or "").strip()
            if url and url not in cache:
                cache[url] = item
    return cache


def estimate_ocr_cost(
    apmd_total: int,
    apmd_cached: int,
    on_demand_rate: float = DEFAULT_ON_DEMAND_USD_PER_PDF,
    batch_rate: float = DEFAULT_BATCH_USD_PER_PDF,
) -> tuple[int, float, float]:
    """Compute net-new PDF count and projected On-Demand and Batch USD costs."""
    net_new = max(0, apmd_total - apmd_cached)
    return net_new, round(net_new * on_demand_rate, 4), round(net_new * batch_rate, 4)


def bucket_deadline_months(months: float | int | None) -> str:
    """Map numeric compliance deadline in months to the canonical tidy bucket code."""
    if months is None or isinstance(months, bool) or months <= 0:
        return "UNSPECIFIED"
    if months <= 1:
        return "LE_1M"
    if months <= 3:
        return "2_3M"
    if months <= 6:
        return "4_6M"
    if months <= 12:
        return "7_12M"
    return "GT_12M"


def load_env_var(name: str, env_path: Path | None = None) -> str | None:
    """Read a non-empty environment variable or key from a local ``.env`` file."""
    from_env = os.environ.get(name, "").strip()
    if from_env:
        return from_env
    dotenv = env_path or Path(".env")
    if not dotenv.is_file():
        return None
    for raw_line in dotenv.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() == name:
            cleaned = value.strip().strip("'\"")
            return cleaned or None
    return None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load a UTF-8 JSONL file, returning an empty list when absent."""
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            rows.append(json.loads(stripped))
    return rows


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    """Atomically write rows to a UTF-8 LF JSONL file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    tmp.replace(path)


def _write_json_atomic(path: Path, payload: Any) -> None:
    """Atomically write indented UTF-8 JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _fetch_page_with_retries(
    url: str,
    fetch_json: Callable[[str], dict[str, Any]],
    max_retries: int,
    retry_sleep_s: float,
) -> dict[str, Any]:
    """Invoke ``fetch_json`` with bounded retry backoff on transient upstream errors."""
    last_exc: Exception | None = None
    for attempt in range(1, max(1, max_retries) + 1):
        try:
            return fetch_json(url)
        except UpstreamApiError as exc:
            last_exc = exc
            if attempt < max_retries and retry_sleep_s > 0:
                time.sleep(retry_sleep_s * attempt)
    raise UpstreamApiError(f"Page fetch failed after {max_retries} attempts: {last_exc}") from (
        last_exc
    )


def _doc_from_dict(raw: dict[str, Any]) -> CensusDocument:
    """Reconstruct a ``CensusDocument`` from a JSONL dictionary."""
    return CensusDocument(
        site_id=str(raw["site_id"]),
        regime=str(raw["regime"]),
        siret=raw.get("siret"),
        siren=raw.get("siren"),
        department_code=str(raw["department_code"]),
        is_metropolitan=bool(raw["is_metropolitan"]),
        is_seveso=bool(raw["is_seveso"]),
        seveso_status=str(raw["seveso_status"]),
        is_ied=bool(raw["is_ied"]),
        priorite_nationale=bool(raw["priorite_nationale"]),
        rubriques=tuple(str(r) for r in raw.get("rubriques") or []),
        document_id=str(raw["document_id"]),
        nom_fichier=str(raw["nom_fichier"]),
        type_fichier=str(raw["type_fichier"]),
        enforcement_kind=str(raw["enforcement_kind"]),
        act_type=str(raw["act_type"]),
        act_date=str(raw["act_date"]),
        url=str(raw["url"]),
        georisques_date_maj=raw.get("georisques_date_maj"),
        site_has_later_lifting=bool(raw.get("site_has_later_lifting", False)),
        site_has_later_sanction=bool(raw.get("site_has_later_sanction", False)),
    )


def run_dry_run(
    year: int,
    data_dir: Path,
    regimes: tuple[str, ...] = DEFAULT_REGIMES,
    page_size: int = DEFAULT_PAGE_SIZE,
    min_interval_s: float = DEFAULT_MIN_REQUEST_INTERVAL_S,
    max_pages: int | None = None,
    cached_urls: set[str] | None = None,
    fetch_json: Callable[[str], dict[str, Any]] | None = None,
    snapshot_date: str | None = None,
    max_page_retries: int = 3,
    retry_sleep_s: float = 1.5,
    emit_digest_candidates: bool = False,
) -> DryRunSummary:
    """Crawl API Georisques v1 metadata, checkpointing progress, without downloading PDFs.

    Args:
        year: Target calendar year (inclusive).
        data_dir: Gitignored workspace directory for ``crawl_state.json`` and ``manifest.jsonl``.
        regimes: Georisques v1 ``regime`` filter codes (default ``("A", "E")``).
        page_size: Records per page (default ``10`` to mitigate F5 BIG-IP chunked drops).
        min_interval_s: Minimum seconds between upstream requests (``0.25`` = ``4 req/s``).
        max_pages: Optional per-regime page cap for smoke tests.
        cached_urls: Set of already-extracted PDF URLs to discount from net-new cost.
        fetch_json: Injectable HTTPS JSON fetcher for unit tests.
        snapshot_date: Explicit ISO date stamp (defaults to current UTC date).
        max_page_retries: Extra retry attempts per page on ``UpstreamApiError``.
        retry_sleep_s: Linear backoff base in seconds between retries.

    Returns:
        ``DryRunSummary`` persisted to ``data_dir / "dry_run_summary.json"``.
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    state_path = data_dir / "crawl_state.json"
    manifest_path = data_dir / "manifest.jsonl"
    digest_path = data_dir / "digest_candidates.jsonl"
    summary_path = data_dir / "dry_run_summary.json"
    fetcher = fetch_json or _http_get_json
    known_cached = cached_urls or set()
    stamp = snapshot_date or datetime.now(tz=UTC).strftime("%Y-%m-%d")

    state: dict[str, Any] = {
        "year": year,
        "snapshot_date": stamp,
        "completed_pages": {r: [] for r in regimes},
        "seen_site_ids": [],
        "metro_sites": 0,
        "drom_sites": 0,
        "siret_14_sites": 0,
        "enforcement_counts": {},
    }
    if state_path.is_file():
        loaded = json.loads(state_path.read_text(encoding="utf-8"))
        if loaded.get("year") == year:
            state = loaded

    seen_sites: set[str] = set(state.get("seen_site_ids") or [])
    enforcement_counts: Counter[str] = Counter(state.get("enforcement_counts") or {})
    collected: list[CensusDocument] = [_doc_from_dict(r) for r in _read_jsonl(manifest_path)]
    digest_collected: list[DigestCandidate] = (
        [_digest_candidate_from_dict(r) for r in _read_jsonl(digest_path)]
        if emit_digest_candidates
        else []
    )
    last_req_ts = 0.0

    def _save_checkpoint() -> None:
        state["seen_site_ids"] = sorted(seen_sites)
        state["enforcement_counts"] = dict(enforcement_counts)
        _write_json_atomic(state_path, state)
        _write_jsonl(manifest_path, (d.to_dict() for d in deduplicate_documents(collected)))
        if emit_digest_candidates:
            _write_jsonl(
                digest_path,
                (d.to_dict() for d in deduplicate_digest_candidates(digest_collected)),
            )

    for regime in regimes:
        done_pages: set[int] = set(state.setdefault("completed_pages", {}).setdefault(regime, []))
        page = 1
        total_pages: int | None = None
        pages_since_save = 0

        while total_pages is None or page <= total_pages:
            if max_pages is not None and page > max_pages:
                break
            if page in done_pages and total_pages is not None:
                page += 1
                continue

            wait = min_interval_s - (time.monotonic() - last_req_ts)
            if wait > 0:
                time.sleep(wait)
            query = urllib.parse.urlencode({"regime": regime, "page": page, "page_size": page_size})
            payload = _fetch_page_with_retries(
                f"{GEORISQUES_V1_URL}?{query}", fetcher, max_page_retries, retry_sleep_s
            )
            last_req_ts = time.monotonic()
            total_pages = int(payload.get("total_pages") or 0)

            if page not in done_pages:
                for site in payload.get("data") or []:
                    if not isinstance(site, dict):
                        continue
                    site_id = str(site.get("codeAIOT") or "").strip()
                    if not site_id or site_id in seen_sites:
                        continue
                    seen_sites.add(site_id)
                    _, is_metro = extract_department_code(site)
                    state["metro_sites" if is_metro else "drom_sites"] += 1
                    if _valid_siret(site.get("siret")):
                        state["siret_14_sites"] += 1
                    apmds, site_counts = collect_site_enforcement_docs(
                        site, year=year, regime_hint=regime
                    )
                    collected.extend(apmds)
                    enforcement_counts.update(site_counts)
                    if emit_digest_candidates:
                        digest_collected.extend(
                            collect_site_digest_candidates(site, year=year, regime_hint=regime)
                        )
                done_pages.add(page)
                state["completed_pages"][regime] = sorted(done_pages)
                pages_since_save += 1
                if pages_since_save >= CHECKPOINT_PAGE_INTERVAL:
                    _save_checkpoint()
                    pages_since_save = 0

            if total_pages == 0:
                break
            page += 1

        _save_checkpoint()

    deduped = deduplicate_documents(collected)
    _write_jsonl(manifest_path, (d.to_dict() for d in deduped))
    if emit_digest_candidates:
        _write_jsonl(
            digest_path,
            (d.to_dict() for d in deduplicate_digest_candidates(digest_collected)),
        )
    apmd_cached = sum(1 for d in deduped if d.url in known_cached)
    net_new, od_usd, batch_usd = estimate_ocr_cost(len(deduped), apmd_cached)

    summary = DryRunSummary(
        year=year,
        snapshot_date=stamp,
        regimes=regimes,
        total_sites_scanned=len(seen_sites),
        metro_sites_scanned=int(state["metro_sites"]),
        drom_sites_scanned=int(state["drom_sites"]),
        sites_with_siret_14=int(state["siret_14_sites"]),
        apmd_total=len(deduped),
        apmd_cached=apmd_cached,
        apmd_net_new=net_new,
        apmd_unique_sites=len({d.site_id for d in deduped}),
        enforcement_counts=dict(sorted(enforcement_counts.items())),
        estimated_on_demand_usd=od_usd,
        estimated_batch_usd=batch_usd,
    )
    _write_json_atomic(summary_path, summary.to_dict())
    return summary


def _fetch_arretify_html_ids(code_aiot: str, token: str, timeout: float = 15.0) -> set[str]:
    """Return document UUIDs exposing ``text/html`` on API Georisques v2 for a site."""
    if not _AIOT_RE.match(code_aiot):
        raise CensusError(f"Unsafe codeAIOT rejected: {code_aiot!r}")
    url = (
        GEORISQUES_V2_DOCS_URL.format(code_aiot=urllib.parse.quote(code_aiot, safe=""))
        + "?mimeType=text/html"
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
            "Connection": "close",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise UpstreamApiError(f"API v2 Arretify check failed for {code_aiot}") from exc

    # API Georisques v2 returns Spring Data pagination under "content".
    items = (
        payload.get("content", payload.get("data", payload))
        if isinstance(payload, dict)
        else payload
    )
    if not isinstance(items, list):
        return set()
    ids: set[str] = set()
    for item in items:
        if isinstance(item, dict):
            doc_id = str(item.get("uuid") or item.get("identifiantFichier") or "").strip()
            if doc_id:
                ids.add(doc_id)
    return ids


def run_fetch_and_probe(
    data_dir: Path,
    pdf_interval_s: float = DEFAULT_PDF_INTERVAL_S,
    check_arretify_v2: bool = False,
    v2_token: str | None = None,
    arretify_fetcher: Callable[[str], set[str]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Download each manifest APMD PDF and record scan and CMap readability metrics.

    Args:
        data_dir: Directory containing ``manifest.jsonl``.
        pdf_interval_s: Minimum seconds between PDF downloads (default ``1.05`` <= ``1 req/s``).
        check_arretify_v2: When True, check API Georisques v2 for ``text/html`` versions.
        v2_token: Optional Cerbere Bearer token for API v2 (never logged).
        arretify_fetcher: Injectable callable returning HTML document IDs for a ``codeAIOT``.

    Returns:
        Mapping of ``url -> probe_result`` persisted to ``probe_results.jsonl``.
    """
    if check_arretify_v2 and arretify_fetcher is None and not v2_token:
        raise CensusError("GEORISQUES_API_TOKEN required for --check-arretify-v2.")

    manifest = _read_jsonl(data_dir / "manifest.jsonl")
    if not manifest:
        raise CensusError(f"No manifest records found in {data_dir / 'manifest.jsonl'}")

    probe_path = data_dir / "probe_results.jsonl"
    existing: dict[str, dict[str, Any]] = {row["url"]: row for row in _read_jsonl(probe_path)}
    pdf_dir = data_dir / "pdfs"
    pdf_dir.mkdir(parents=True, exist_ok=True)
    site_html_cache: dict[str, set[str]] = {}
    last_dl_ts = 0.0

    with probe_path.open("a", encoding="utf-8", newline="\n") as out_fh:
        for doc in manifest:
            url = str(doc["url"])
            if url in existing:
                continue
            wait = pdf_interval_s - (time.monotonic() - last_dl_ts)
            if wait > 0:
                time.sleep(wait)
            stem = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
            try:
                pdf_path = download_pdf(url, pdf_dir, stem, overwrite=False)
                metrics = inspect_pdf(pdf_path)
                raw_text = _extract_native_pdf_text(pdf_path) if not metrics.is_scanned else ""
                native_present = not metrics.is_scanned
                readable = native_present and is_readable_native_text(raw_text)
                record: dict[str, Any] = {
                    "url": url,
                    "site_id": doc["site_id"],
                    "file_path": str(pdf_path),
                    "size_bytes": metrics.size_bytes,
                    "page_count": metrics.page_count,
                    "extracted_chars": metrics.extracted_chars,
                    "is_scanned": metrics.is_scanned,
                    "is_native_layer_present": native_present,
                    "is_readable_native": readable,
                    "is_corrupted_cmap": native_present and not readable,
                    "error": None,
                }
            except (UpstreamApiError, PdfInspectionError, GeminiExtractionError) as exc:
                record = {"url": url, "site_id": doc["site_id"], "error": str(exc)[:240]}
            last_dl_ts = time.monotonic()

            if check_arretify_v2 and record.get("error") is None:
                site_id = str(doc["site_id"])
                try:
                    if site_id not in site_html_cache:
                        if arretify_fetcher is not None:
                            site_html_cache[site_id] = arretify_fetcher(site_id)
                        elif v2_token:
                            site_html_cache[site_id] = _fetch_arretify_html_ids(site_id, v2_token)
                    record["arretify_html_available"] = (
                        str(doc.get("document_id") or "") in site_html_cache[site_id]
                    )
                except UpstreamApiError as exc:
                    record["arretify_html_available"] = None
                    record["arretify_error"] = str(exc)[:240]

            out_fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            out_fh.flush()
            existing[url] = record

    return existing


def _sanitize_non_conformities(raw_items: Any) -> list[dict[str, Any]]:
    """Normalize and strip incidental PII from extracted non-conformity entries."""
    if not isinstance(raw_items, list):
        return []
    cleaned: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        category = str(item.get("category") or "OTHER")
        if category not in VALID_CATEGORIES:
            category = "OTHER"
        severity = str(item.get("severity") or "MINOR")
        if severity not in VALID_SEVERITIES:
            severity = "MINOR"
        raw_months = item.get("compliance_deadline_months")
        months = (
            raw_months
            if isinstance(raw_months, (int, float)) and not isinstance(raw_months, bool)
            else None
        )
        raw_page = item.get("source_pdf_page")
        page = raw_page if isinstance(raw_page, int) and raw_page >= 1 else None
        cleaned.append(
            {
                "category": category,
                "severity": severity,
                "summary": strip_pii(str(item.get("summary") or "").strip())[:240],
                "compliance_deadline_months": months,
                "source_pdf_page": page,
            }
        )
    return cleaned


def _sanitize_financial(raw: Any) -> dict[str, Any]:
    """Normalize extracted financial exposure fields."""
    if not isinstance(raw, dict):
        return {"has_fine_or_astreinte": False, "suspension_risk": False}
    return {
        "has_fine_or_astreinte": bool(raw.get("has_fine_or_astreinte", False)),
        "administrative_fine_eur": raw.get("administrative_fine_eur"),
        "daily_astreinte_eur": raw.get("daily_astreinte_eur"),
        "suspension_risk": bool(raw.get("suspension_risk", False)),
    }


def run_extract(
    data_dir: Path,
    max_cost_usd: float,
    estimated_unit_cost_usd: float = DEFAULT_ON_DEMAND_USD_PER_PDF,
    external_cache: dict[str, dict[str, Any]] | None = None,
    gemini_caller: Callable[[dict[str, Any]], tuple[dict[str, Any], dict[str, Any]]] | None = None,
    model: str = DEFAULT_GEMINI_MODEL,
    endpoint: str = DEFAULT_GEMINI_ENDPOINT,
    thinking_budget: int = DEFAULT_THINKING_BUDGET,
) -> dict[str, dict[str, Any]]:
    """Extract structured non-conformities for probed APMD PDFs under a hard cost cap.

    Checks ``spent_usd + estimated_unit_cost_usd <= max_cost_usd`` strictly before
    each live API call so interrupted runs preserve every completed extraction in
    ``extractions.jsonl`` without exceeding budget.

    Args:
        data_dir: Directory containing ``manifest.jsonl`` and ``probe_results.jsonl``.
        max_cost_usd: Hard upper bound on estimated live Gemini spend for this run.
        estimated_unit_cost_usd: Conservative per-call USD reservation.
        external_cache: Optional pre-extracted records keyed by ``source_pdf_url``.
        gemini_caller: Injectable Gemini REST caller for unit tests.
        model: Gemini model identifier when using live API calls.
        endpoint: Gemini backend selector (``vertex-express`` or ``ai-studio``).
        thinking_budget: Token cap for Gemini thinking config.

    Returns:
        Mapping of ``url -> extraction_record`` persisted to ``extractions.jsonl``.

    Raises:
        CensusError: If ``manifest.jsonl`` or ``probe_results.jsonl`` is missing.
        CostLimitExceededError: When the next live call would exceed ``max_cost_usd``.
    """
    if max_cost_usd < 0:
        raise CensusError("--max-cost-usd must be non-negative.")
    manifest = _read_jsonl(data_dir / "manifest.jsonl")
    probes = {row["url"]: row for row in _read_jsonl(data_dir / "probe_results.jsonl")}
    if not manifest or not probes:
        raise CensusError("Run --dry-run and --fetch-and-probe before --extract.")

    out_path = data_dir / "extractions.jsonl"
    existing: dict[str, dict[str, Any]] = {row["url"]: row for row in _read_jsonl(out_path)}
    cache = external_cache or {}
    caller = gemini_caller
    api_key: str | None = None
    reserved_usd = 0.0

    with out_path.open("a", encoding="utf-8", newline="\n") as out_fh:
        for doc in manifest:
            url = str(doc["url"])
            if url in existing:
                continue
            probe = probes.get(url)
            if not probe or probe.get("error"):
                continue

            if url in cache:
                cached = cache[url]
                row: dict[str, Any] = {
                    "url": url,
                    "site_id": doc["site_id"],
                    "status": "EXTRACTED",
                    "source": "cache",
                    "page_count": probe.get("page_count"),
                    "is_scanned": bool(probe.get("is_scanned")),
                    "is_corrupted_cmap": bool(probe.get("is_corrupted_cmap")),
                    "arretify_html_available": probe.get("arretify_html_available"),
                    "non_conformities": _sanitize_non_conformities(cached.get("non_conformities")),
                    "financial_exposure": _sanitize_financial(cached.get("financial_exposure")),
                }
                out_fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                out_fh.flush()
                existing[url] = row
                continue

            size_bytes = int(probe.get("size_bytes") or 0)
            page_count = int(probe.get("page_count") or 0)
            if size_bytes > MAX_EXTRACTION_PDF_BYTES or page_count > MAX_EXTRACTION_PDF_PAGES:
                skipped = {
                    "url": url,
                    "site_id": doc["site_id"],
                    "status": "SKIPPED_OVERSIZED",
                    "page_count": page_count,
                    "size_bytes": size_bytes,
                }
                out_fh.write(json.dumps(skipped, ensure_ascii=False) + "\n")
                out_fh.flush()
                existing[url] = skipped
                continue

            if reserved_usd + estimated_unit_cost_usd > max_cost_usd:
                raise CostLimitExceededError(
                    f"Stopped before {url}: reserved {reserved_usd:.4f} USD + "
                    f"{estimated_unit_cost_usd:.4f} USD exceeds --max-cost-usd {max_cost_usd:.4f}."
                )

            pdf_path = Path(str(probe["file_path"]))
            use_native_text = bool(probe.get("is_readable_native"))
            synthetic_manifest: dict[str, Any] = {
                "site_id": doc["site_id"],
                "establishment_name": f"ICPE {doc['site_id']}",
                "selected_document": {
                    "act_type": doc["act_type"],
                    "act_date": doc["act_date"],
                    "url": url,
                },
                "pdf_metrics": {"page_count": page_count, "is_scanned": not use_native_text},
            }
            pdf_text = _extract_native_pdf_text(pdf_path) if use_native_text else None
            pdf_bytes = None if use_native_text else pdf_path.read_bytes()
            payload = build_gemini_request_payload(
                synthetic_manifest, pdf_text, pdf_bytes, thinking_budget=thinking_budget
            )

            # Fail fast on missing credentials before counting the call against budget.
            if caller is None and api_key is None:
                api_key = load_api_key()
            reserved_usd += estimated_unit_cost_usd
            try:
                if caller is None:
                    assert api_key is not None
                    parsed, usage = call_gemini_api_with_usage(
                        payload, api_key=api_key, model=model, endpoint=endpoint
                    )
                else:
                    parsed, usage = caller(payload)
            except GeminiExtractionError as exc:
                failed_row: dict[str, Any] = {
                    "url": url,
                    "site_id": doc["site_id"],
                    "status": "FAILED",
                    "error": str(exc)[:240],
                }
                out_fh.write(json.dumps(failed_row, ensure_ascii=False) + "\n")
                out_fh.flush()
                existing[url] = failed_row
                continue

            extracted_row: dict[str, Any] = {
                "url": url,
                "site_id": doc["site_id"],
                "status": "EXTRACTED",
                "source": "gemini",
                "page_count": page_count,
                "is_scanned": bool(probe.get("is_scanned")),
                "is_corrupted_cmap": bool(probe.get("is_corrupted_cmap")),
                "arretify_html_available": probe.get("arretify_html_available"),
                "non_conformities": _sanitize_non_conformities(parsed.get("non_conformities")),
                "financial_exposure": _sanitize_financial(parsed.get("financial_exposure")),
                "usage_metadata": usage,
                "extracted_at": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            out_fh.write(json.dumps(extracted_row, ensure_ascii=False) + "\n")
            out_fh.flush()
            existing[url] = extracted_row

    return existing


def _build_department_rows(
    site_meta: dict[str, dict[str, Any]],
    site_apmd_counts: Counter[str],
    site_nc_counts: Counter[str],
    suspension_sites: set[str],
    min_dept_sites: int,
) -> list[dict[str, Any]]:
    """Aggregate site-level counts by department, folding small departments into AUTRES."""
    total_sites = len(site_meta)
    groups: dict[str, list[str]] = defaultdict(list)
    for site_id, meta in site_meta.items():
        groups[str(meta["department_code"])].append(site_id)

    def _summarize(code: str, ids: list[str], metro_flag: str) -> dict[str, Any]:
        return {
            "department_code": code,
            "is_metropolitan": metro_flag,
            "sites_count": len(ids),
            "sites_share_pct": _pct(len(ids), total_sites),
            "apmd_count": sum(site_apmd_counts[sid] for sid in ids),
            "nc_count": sum(site_nc_counts[sid] for sid in ids),
            "with_later_lifting_sites_count": sum(
                1 for sid in ids if site_meta[sid]["site_has_later_lifting"]
            ),
            "with_later_sanction_sites_count": sum(
                1 for sid in ids if site_meta[sid]["site_has_later_sanction"]
            ),
            "suspension_risk_sites_count": sum(1 for sid in ids if sid in suspension_sites),
            "seveso_sites_count": sum(1 for sid in ids if site_meta[sid]["is_seveso"]),
            "ied_sites_count": sum(1 for sid in ids if site_meta[sid]["is_ied"]),
        }

    rows: list[dict[str, Any]] = []
    autres_ids: list[str] = []
    for code, ids in groups.items():
        if code == "UNKNOWN" or len(ids) < min_dept_sites:
            autres_ids.extend(ids)
            continue
        metro_values = {bool(site_meta[sid]["is_metropolitan"]) for sid in ids}
        flag = (
            "true" if metro_values == {True} else ("false" if metro_values == {False} else "mixed")
        )
        rows.append(_summarize(code, ids, flag))

    rows.sort(key=lambda r: (-int(r["sites_count"]), str(r["department_code"])))
    if autres_ids:
        metro_values = {bool(site_meta[sid]["is_metropolitan"]) for sid in autres_ids}
        flag = (
            "true" if metro_values == {True} else ("false" if metro_values == {False} else "mixed")
        )
        rows.append(_summarize("AUTRES", autres_ids, flag))
    return rows


def compute_aggregates(
    manifest_docs: list[dict[str, Any]],
    extractions: dict[str, dict[str, Any]],
    summary_meta: dict[str, Any],
    min_dept_sites: int = MIN_DEPARTMENT_AGGREGATE_SITES,
) -> dict[str, Any]:
    """Compute strictly anonymized single-grain aggregate tables for ``data.gouv.fr``.

    Args:
        manifest_docs: Deduplicated APMD manifest dictionaries.
        extractions: Mapping of ``url -> extraction_record``.
        summary_meta: Metadata dictionary from ``dry_run_summary.json``.
        min_dept_sites: Minimum unique sites required to list a department individually.

    Returns:
        Dictionary containing ``metadata`` and the 5 table lists:
        ``indicateurs_globaux``, ``categories_nc``, ``delais_nc``, ``departements``,
        and ``rubriques``.
    """
    year = int(summary_meta.get("year") or 2026)
    snapshot_date = str(summary_meta.get("snapshot_date") or "")

    site_meta: dict[str, dict[str, Any]] = {}
    site_apmd_counts: Counter[str] = Counter()
    site_nc_counts: Counter[str] = Counter()
    cat_nc_counts: Counter[str] = Counter()
    cat_sites: dict[str, set[str]] = defaultdict(set)
    deadline_counts: Counter[str] = Counter()
    rubrique_sites: dict[str, set[str]] = defaultdict(set)
    suspension_sites: set[str] = set()
    fine_sites: set[str] = set()

    extracted_docs = 0
    scanned_docs = 0
    cmap_docs = 0
    arretify_checked = 0
    arretify_html = 0

    for doc in manifest_docs:
        sid = str(doc["site_id"])
        site_apmd_counts[sid] += 1
        if sid not in site_meta:
            site_meta[sid] = dict(doc)
        else:
            site_meta[sid]["site_has_later_lifting"] = bool(
                site_meta[sid].get("site_has_later_lifting") or doc.get("site_has_later_lifting")
            )
            site_meta[sid]["site_has_later_sanction"] = bool(
                site_meta[sid].get("site_has_later_sanction") or doc.get("site_has_later_sanction")
            )
        for rub in doc.get("rubriques") or []:
            rubrique_sites[str(rub)].add(sid)

        ext = extractions.get(str(doc["url"]))
        if not ext or ext.get("status") != "EXTRACTED":
            continue
        extracted_docs += 1
        if ext.get("is_scanned"):
            scanned_docs += 1
        if ext.get("is_corrupted_cmap"):
            cmap_docs += 1
        if ext.get("arretify_html_available") is not None:
            arretify_checked += 1
            if ext.get("arretify_html_available"):
                arretify_html += 1

        fin = ext.get("financial_exposure") or {}
        if fin.get("suspension_risk"):
            suspension_sites.add(sid)
        if fin.get("has_fine_or_astreinte"):
            fine_sites.add(sid)

        for nc in ext.get("non_conformities") or []:
            raw_cat = str(nc.get("category") or "OTHER")
            cat = raw_cat if raw_cat in CATEGORY_LABELS_FR else "OTHER"
            cat_nc_counts[cat] += 1
            cat_sites[cat].add(sid)
            site_nc_counts[sid] += 1
            deadline_counts[bucket_deadline_months(nc.get("compliance_deadline_months"))] += 1

    total_sites = len(site_meta)
    total_nc = sum(cat_nc_counts.values())
    apmd_total = len(manifest_docs)
    apmd_metro = sum(1 for d in manifest_docs if d.get("is_metropolitan"))
    apmd_drom = apmd_total - apmd_metro

    def _kpi(
        code: str, label: str, value: int | float, unit: str, denom: str, note: str = ""
    ) -> dict[str, Any]:
        return {
            "metric_code": code,
            "label_fr": label,
            "value": value,
            "unit": unit,
            "denominator_label": denom,
            "snapshot_date": snapshot_date,
            "scope_note": note,
        }

    total_scanned = int(summary_meta.get("total_sites_scanned") or 0)
    siret_14 = int(summary_meta.get("sites_with_siret_14") or 0)
    kpis: list[dict[str, Any]] = [
        _kpi(
            "TOTAL_SITES_SCANNED",
            "Établissements ICPE A et E parcourus",
            total_scanned,
            "etablissements",
            "univers_ae",
            "France métropolitaine et DROM",
        ),
        _kpi(
            "METRO_SITES_SCANNED",
            "Établissements A et E en France métropolitaine",
            int(summary_meta.get("metro_sites_scanned") or 0),
            "etablissements",
            "univers_ae",
        ),
        _kpi(
            "DROM_SITES_SCANNED",
            "Établissements A et E en DROM",
            int(summary_meta.get("drom_sites_scanned") or 0),
            "etablissements",
            "univers_ae",
        ),
        _kpi(
            "SITES_WITH_SIRET_14",
            "Établissements avec SIRET renseigné à 14 chiffres",
            siret_14,
            "etablissements",
            "univers_ae",
            "Format 14 chiffres uniquement",
        ),
        _kpi(
            "SITES_WITH_SIRET_14_PCT",
            "Part d'établissements avec SIRET renseigné à 14 chiffres",
            _pct(siret_14, total_scanned, 2),
            "pourcent",
            "univers_ae",
        ),
        _kpi(
            "APMD_TOTAL",
            f"Arrêtés de mise en demeure datés de {year}",
            apmd_total,
            "actes",
            f"apmd_{year}",
        ),
        _kpi(
            "APMD_METRO",
            f"Mises en demeure {year} en France métropolitaine",
            apmd_metro,
            "actes",
            f"apmd_{year}",
        ),
        _kpi("APMD_DROM", f"Mises en demeure {year} en DROM", apmd_drom, "actes", f"apmd_{year}"),
        _kpi(
            "APMD_UNIQUE_SITES",
            f"Établissements distincts concernés en {year}",
            total_sites,
            "etablissements",
            f"sites_apmd_{year}",
        ),
        _kpi(
            "APMD_EXTRACTED",
            "Mises en demeure structurées avec succès",
            extracted_docs,
            "actes",
            f"apmd_{year}",
        ),
        _kpi(
            "APMD_SCANNED_COUNT",
            "Mises en demeure en PDF scanné image",
            scanned_docs,
            "actes",
            "apmd_extraits",
        ),
        _kpi(
            "APMD_SCANNED_PCT",
            "Part de mises en demeure en PDF scanné image",
            _pct(scanned_docs, extracted_docs),
            "pourcent",
            "apmd_extraits",
        ),
        _kpi(
            "APMD_CORRUPTED_CMAP_COUNT",
            "PDF natifs à table ToUnicode corrompue",
            cmap_docs,
            "actes",
            "apmd_extraits",
        ),
        _kpi(
            "NC_TOTAL",
            "Non-conformités structurées extraites",
            total_nc,
            "non_conformites",
            "apmd_extraits",
        ),
        _kpi(
            "SUSPENSION_RISK_SITES_COUNT",
            "Établissements avec risque de suspension L.171-8 cité",
            len(suspension_sites),
            "etablissements",
            f"sites_apmd_{year}",
        ),
        _kpi(
            "SUSPENSION_RISK_SITES_PCT",
            "Part d'établissements avec risque L.171-8 cité",
            _pct(len(suspension_sites), total_sites),
            "pourcent",
            f"sites_apmd_{year}",
        ),
        _kpi(
            "FINE_OR_ASTREINTE_SITES_COUNT",
            "Établissements avec amende ou astreinte mentionnée",
            len(fine_sites),
            "etablissements",
            f"sites_apmd_{year}",
        ),
    ]
    enf_counts = summary_meta.get("enforcement_counts") or {}
    for kind in ENFORCEMENT_KINDS:
        kpis.append(
            _kpi(
                f"ENFORCEMENT_{kind}_COUNT",
                f"Actes de police {kind} datés de {year}",
                int(enf_counts.get(kind, 0)),
                "actes",
                f"police_{year}",
            )
        )
    if arretify_checked > 0:
        kpis.append(
            _kpi(
                "ARRETIFY_HTML_CHECKED_COUNT",
                "Mises en demeure vérifiées sur API v2 Arrêtify",
                arretify_checked,
                "actes",
                "apmd_extraits",
            )
        )
        kpis.append(
            _kpi(
                "ARRETIFY_HTML_AVAILABLE_COUNT",
                "Mises en demeure disponibles en HTML Arrêtify",
                arretify_html,
                "actes",
                "arretify_verifies",
            )
        )
        kpis.append(
            _kpi(
                "ARRETIFY_HTML_AVAILABLE_PCT",
                "Part de mises en demeure en HTML Arrêtify",
                _pct(arretify_html, arretify_checked),
                "pourcent",
                "arretify_verifies",
            )
        )

    cat_rows = [
        {
            "category_code": code,
            "label_fr": CATEGORY_LABELS_FR[code][0],
            "motif_group": CATEGORY_LABELS_FR[code][1],
            "nc_count": cat_nc_counts.get(code, 0),
            "nc_share_pct": _pct(cat_nc_counts.get(code, 0), total_nc),
            "sites_affected_count": len(cat_sites.get(code, set())),
            "sites_affected_pct": _pct(len(cat_sites.get(code, set())), total_sites),
        }
        for code in sorted(CATEGORY_LABELS_FR, key=lambda c: (-cat_nc_counts.get(c, 0), c))
    ]

    deadline_rows = [
        {
            "deadline_bucket": bucket,
            "label_fr": label,
            "nc_count": deadline_counts.get(bucket, 0),
            "nc_share_pct": _pct(deadline_counts.get(bucket, 0), total_nc),
        }
        for bucket, label in DEADLINE_BUCKETS
    ]

    dept_rows = _build_department_rows(
        site_meta, site_apmd_counts, site_nc_counts, suspension_sites, min_dept_sites
    )

    rubrique_rows = [
        {
            "rubrique_code": code,
            "sites_count": len(ids),
            "sites_share_pct": _pct(len(ids), total_sites),
            "nc_count": sum(site_nc_counts[sid] for sid in ids),
            "suspension_risk_sites_count": sum(1 for sid in ids if sid in suspension_sites),
            "seveso_sites_count": sum(1 for sid in ids if site_meta[sid]["is_seveso"]),
            "ied_sites_count": sum(1 for sid in ids if site_meta[sid]["is_ied"]),
            "multi_label_note": "Effectifs non additifs (multi-rubriques).",
        }
        for code, ids in sorted(rubrique_sites.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ]

    return {
        "metadata": {
            "year": year,
            "snapshot_date": snapshot_date,
            "scope": (
                f"Recensement exhaustif des APMD datés du {year}-01-01 au {year}-12-31 (A et E)."
            ),
            "source": "MTE / DREAL (API Géorisques v1/v2), Licence Ouverte Etalab v2.0",
            "min_department_sites": min_dept_sites,
            "apmd_total": apmd_total,
            "apmd_unique_sites": total_sites,
            "apmd_extracted": extracted_docs,
            "nc_total": total_nc,
        },
        "indicateurs_globaux": kpis,
        "categories_nc": cat_rows,
        "delais_nc": deadline_rows,
        "departements": dept_rows,
        "rubriques": rubrique_rows,
    }


def write_tidy_exports(aggregates: dict[str, Any], out_dir: Path, year: int) -> list[Path]:
    """Write 5 tidy UTF-8 (no BOM, LF) CSVs and 1 JSON aggregate with PII assertions.

    Args:
        aggregates: Output dictionary returned by ``compute_aggregates``.
        out_dir: Destination directory for ``census_icpe_<year>_*`` files.
        year: Calendar year embedded in output filenames.

    Returns:
        List of all 6 written file paths.

    Raises:
        CensusError: If any column header violates ASCII ``snake_case <= 63B`` or if
            a 14-digit identifier or Georisques PDF URL leaks into any output.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    table_names = (
        "indicateurs_globaux",
        "categories_nc",
        "delais_nc",
        "departements",
        "rubriques",
    )

    for table in table_names:
        rows: list[dict[str, Any]] = aggregates.get(table) or []
        if not rows:
            raise CensusError(f"Cannot export empty aggregate table: {table}")
        fieldnames = list(rows[0].keys())
        for col in fieldnames:
            if len(col.encode("utf-8")) > 63 or not _TIDY_COL_RE.match(col):
                raise CensusError(f"Invalid tidy CSV column header in {table}: {col!r}")
        csv_path = out_dir / f"census_icpe_{year}_{table}.csv"
        tmp = csv_path.with_suffix(".csv.tmp")
        with tmp.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        tmp.replace(csv_path)
        written.append(csv_path)

    json_path = out_dir / f"census_icpe_{year}_agregat.json"
    _write_json_atomic(json_path, aggregates)
    written.append(json_path)

    for path in written:
        text = path.read_text(encoding="utf-8")
        if _FOURTEEN_DIGIT_RE.search(text) or "webappReport" in text or "@" in text:
            raise CensusError(f"Potential PII or identifier leak detected in {path.name}")
    return written


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``census_2026.py``."""
    parser = argparse.ArgumentParser(description="Exhaustive annual ICPE APMD census pipeline.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Crawl metadata & estimate OCR cost.")
    mode.add_argument("--fetch-and-probe", action="store_true", help="Download PDFs & check CMap.")
    mode.add_argument("--extract", action="store_true", help="Run Gemini OCR under --max-cost-usd.")
    mode.add_argument("--aggregate", action="store_true", help="Emit anonymized tidy CSVs + JSON.")

    parser.add_argument(
        "--year", type=int, default=2026, help="Target calendar year (default 2026)."
    )
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--regimes", nargs="+", default=list(DEFAULT_REGIMES))
    parser.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE)
    parser.add_argument("--max-pages", type=int, default=None, help="Optional per-regime cap.")
    parser.add_argument(
        "--max-cost-usd", type=float, default=40.0, help="Hard USD cap for extract."
    )
    parser.add_argument("--check-arretify-v2", action="store_true")
    parser.add_argument(
        "--emit-digest-candidates",
        action="store_true",
        help="Also write gitignored digest_candidates.jsonl during --dry-run.",
    )
    parser.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    parser.add_argument("--endpoint", default=DEFAULT_GEMINI_ENDPOINT)
    parser.add_argument("--thinking-budget", type=int, default=DEFAULT_THINKING_BUDGET)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``census_2026.py``."""
    args = build_arg_parser().parse_args(argv)
    sample_cache = load_existing_sample_cache(DEFAULT_SAMPLE_CACHE_PATHS)

    if args.dry_run:
        summary = run_dry_run(
            year=args.year,
            data_dir=args.data_dir,
            regimes=tuple(args.regimes),
            page_size=args.page_size,
            max_pages=args.max_pages,
            cached_urls=set(sample_cache.keys()),
            emit_digest_candidates=args.emit_digest_candidates,
        )
        print(json.dumps(summary.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.fetch_and_probe:
        token = load_env_var("GEORISQUES_API_TOKEN") if args.check_arretify_v2 else None
        results = run_fetch_and_probe(
            data_dir=args.data_dir,
            check_arretify_v2=args.check_arretify_v2,
            v2_token=token,
        )
        print(json.dumps({"probed_count": len(results)}, indent=2))
        return 0

    if args.extract:
        extracted = run_extract(
            data_dir=args.data_dir,
            max_cost_usd=args.max_cost_usd,
            external_cache=sample_cache,
            model=args.model,
            endpoint=args.endpoint,
            thinking_budget=args.thinking_budget,
        )
        print(json.dumps({"extracted_count": len(extracted)}, indent=2))
        return 0

    manifest_docs = _read_jsonl(args.data_dir / "manifest.jsonl")
    extractions = {row["url"]: row for row in _read_jsonl(args.data_dir / "extractions.jsonl")}
    summary_path = args.data_dir / "dry_run_summary.json"
    summary_meta = (
        json.loads(summary_path.read_text(encoding="utf-8"))
        if summary_path.is_file()
        else {"year": args.year}
    )
    agg = compute_aggregates(manifest_docs, extractions, summary_meta)
    written = write_tidy_exports(agg, args.out_dir, year=args.year)
    print(json.dumps({"written_files": [str(p) for p in written]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
