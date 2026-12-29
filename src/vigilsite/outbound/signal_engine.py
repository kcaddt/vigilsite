"""Read-only ICPE catalog signal engine for VigilSite's automated outbound workflow.

Reads compiled ``catalog.sqlite`` or ``catalog.sqlite.gz`` strictly read-only
(``?mode=ro`` + ``PRAGMA query_only = ON``, 512 MiB gzip cap, SQLite magic header
verification, O(N) ``WHERE status_code != 'NONE'`` query + single linear pass over
``sites_fts`` for rows missing ``rubriques_json``).

Key production invariants enforced at 0 EUR incremental OCR:
- Propagates pre-extracted ``gemini-helium`` OCR metadata (``primary_category``,
  ``deadline_date``, ``suspension_risk``, ``nc_count``, ``top_nc_summary``,
  ``ai_summary``).
- Enforces 1-slot-per-``site_id`` deduplication (collapsing same-site multi-PDF
  acts into one highest-scoring ``OutboundSignal`` plus ``extra_act_urls``).
- Detects operator mismatches (e.g. ``CARTOL INDUSTRIE`` vs legacy closed SIRET
  owner ``HEULIEZ SAS``), preserving both names, flagging ``operator_mismatch=True``,
  keeping ``catalog_site_name`` as the lead display name, and preventing Angle A HQ
  misrouting.
- Applies rolling 21-day freshness (``act_date <= run_date`` blocking year-2200
  typos), ``LIFTED`` exclusion, ``emitted_urls`` deduplication, low-WTP noise
  filtering, EI ``1000`` and public ``7xxx`` (plus offline SIREN ``1``/``2``)
  exclusions, workspace-domain suppression, and per-angle diversity selection.
"""

from __future__ import annotations

import gzip
import json
import re
import sqlite3
import tempfile
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from vigilsite.exceptions import CatalogUnavailableError
from vigilsite.outbound.enrichment import (
    DinumCorporateProfile,
    normalize_ascii_text,
    normalize_domain_name,
    strip_incidental_pii,
)
from vigilsite.outbound.models import (
    ALLOWED_GEORISQUES_PDF_HOSTS,
    OutboundAngle,
    OutboundSignal,
)

# Real 58,160-site FTS5 production catalog.sqlite.gz (~33 MiB) decompresses to ~259 MiB.
MAX_SQLITE_GZ_UNCOMPRESSED_BYTES: Final[int] = 512 * 1024 * 1024
_SQLITE_MAGIC: Final[bytes] = b"SQLite format 3\x00"
_DROM_DEPT_PREFIXES: Final[tuple[str, ...]] = ("971", "972", "973", "974", "976")

DIGEST_ELIGIBLE_KINDS: Final[frozenset[str]] = frozenset(
    {"APMD", "URGENCE", "SANCTION", "CONSERVATOIRE"}
)
_SSP_CATALOG_CATEGORIES: Final[frozenset[str]] = frozenset(
    {"SOIL_GROUNDWATER", "PFAS_HAZARDOUS_SUBSTANCES"}
)
NOISE_AGRI_PREFIX: Final[str] = "21"
NOISE_QUARRY_RUBRIQUES: Final[frozenset[str]] = frozenset({"2510", "2515", "2516", "2517"})
NOISE_VHU_RUBRIQUES: Final[frozenset[str]] = frozenset({"2712"})
LOGISTICS_RUBRIQUES: Final[frozenset[str]] = frozenset({"1510", "1511"})
CHEM_HAZMAT_PREFIXES: Final[tuple[str, ...]] = ("34", "41", "43", "45", "47", "48")

_ENFORCEMENT_PRIORITY: Final[dict[str, int]] = {
    "URGENCE": 4,
    "SANCTION": 3,
    "CONSERVATOIRE": 2,
    "APMD": 1,
}
_NC_SEVERITY_RANK: Final[dict[str, int]] = {"CRITICAL": 3, "MAJOR": 2, "MINOR": 1}

_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SIREN_RE: Final[re.Pattern[str]] = re.compile(r"^\d{9}$")
_SIRET_RE: Final[re.Pattern[str]] = re.compile(r"^\d{14}$")
_APMD_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"(?<![a-z0-9])(apmd|med)(?![a-z0-9])")
_RUBRIQUE_4DIGIT_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}")
_RUBRIQUE_4DIGIT_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"(?<!\d)\d{4}(?!\d)")
_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9]+")

# French legal-form and boilerplate tokens excluded from operator name overlap checks
# so two unrelated entities sharing "SAS" or "SOCIETE" never produce a false match.
_OPERATOR_STOPWORDS: Final[frozenset[str]] = frozenset(
    {
        "a",
        "anonyme",
        "au",
        "aux",
        "cie",
        "compagnie",
        "d",
        "de",
        "des",
        "du",
        "en",
        "et",
        "etablissement",
        "etablissements",
        "ets",
        "eurl",
        "gie",
        "l",
        "la",
        "le",
        "les",
        "nouvelle",
        "sa",
        "sarl",
        "sas",
        "sasu",
        "sc",
        "sca",
        "sci",
        "scs",
        "selarl",
        "selas",
        "site",
        "snc",
        "societe",
        "ste",
        "usine",
    }
)

_FILENAME_SSP_RE: Final[re.Pattern[str]] = re.compile(
    r"(plan.?gestion|pollut|diag.?e.?sout|eaux.?sout|sols?.?pollu|"
    r"piezo|pfas|cessation|remise.?en.?etat|tierce.?expert|rehabilit)",
    re.IGNORECASE,
)

# High-precision BE_COMMAND_REQUIRED patterns audited on native DREAL inspection PDFs.
_BE_COMMAND_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "PO_OR_QUOTE_FOR_BE",
        re.compile(
            r"\b(?:bon de commande|devis (?:signe|valide|accepte|demande)|"
            r"commande aupres|commande a un|justifiant (?:de )?la commande|mandater un)\b"
            r"[^.]{0,100}"
            r"\b(?:bureau d['’]etudes?|organisme (?:agree|accredite|habilite|de controle)|"
            r"orgranisme habilite|cabinet)\b"
            r"|\b(?:bureau d['’]etudes?)\b"
            r"[^.]{0,100}"
            r"\b(?:bon de commande|devis (?:signe|valide|accepte|est demande)|commande signee)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SSP_PLAN_GESTION_OR_DIAG",
        re.compile(
            r"\b(?:plan de gestion (?:de la pollution|des? sols?|de rehabilitation|"
            r"des mesures de rehabilitation|de depollution)"
            r"|diagnostic (?:de )?(?:pollution|sols?|des? sols|des? eaux souterraines|"
            r"environnemental des sols)"
            r"|interpretation de l['’]etat des milieux"
            r"|evaluation quantitative des risques sanitaires|\beqrs\b"
            r"|attes[-\s]?(?:secur|memoire|travaux)"
            r"|nf\s*x\s*31[-\s]?620)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "TIERCE_EXPERTISE",
        re.compile(
            r"\b(?:tierce expertise|tiers expert)\b[^.]{0,80}"
            r"\b(?:realis|transmet|fournir|mandat|engage|delai|mois|prescri|demande)\b"
            r"|\b(?:realis|transmet|fournir|mandat|engage|prescri|demande)\b[^.]{0,80}"
            r"\b(?:tierce expertise|tiers expert)\b",
            re.IGNORECASE,
        ),
    ),
)

# Strictly private internal GTM seed list of environmental/SSP consultancies.
# Never exposed to prospects; verified against linter_v7 anti-defamation rules.
_PRIVATE_BE_NAMES: Final[tuple[str, ...]] = (
    "aecom",
    "altereo",
    "ameten",
    "antea",
    "anteagroup",
    "arcadis",
    "artelia",
    "auddice",
    "biotope",
    "burgeap",
    "cabinet merlin",
    "calligee",
    "cereg",
    "ecosphere",
    "egis",
    "encem",
    "envisol",
    "eodd",
    "erm",
    "fondasol",
    "geoderis",
    "geoscop",
    "geotec",
    "ginger",
    "golder",
    "hpc envirotec",
    "hydrogeotechnique",
    "icf environnement",
    "ingerop",
    "kalies",
    "neodyme",
    "ramboll",
    "safege",
    "sapoval",
    "serpol",
    "setec",
    "stantec",
    "suez consulting",
    "tauw",
    "terradea",
    "tesora",
    "valgo",
    "wsp",
)

_COMPILED_PRIVATE_BE: Final[tuple[tuple[str, re.Pattern[str]], ...]] = tuple(
    (
        name,
        re.compile(
            r"(?<![a-z])" + re.escape(name) + r"(?![a-z])",
            0 if len(name) <= 3 else re.IGNORECASE,
        ),
    )
    for name in _PRIVATE_BE_NAMES
)

_CATALOG_SITES_QUERY: Final[str] = (
    "SELECT site_id, siret, siren, name, city, dept, regime, seveso, "
    "is_ied, is_national_priority, act_date, status_code, status_label, "
    "deadline_date, lifted_date, sanction_date, suspension_risk, "
    "primary_category, pdf_url, pdf_doc_id, georisques_date_maj, "
    "ai_summary, rubriques_json, ncs_json, timeline_json "
    "FROM sites "
    "WHERE status_code != 'NONE'"
)
_CATALOG_FTS_RUBRIQUES_QUERY: Final[str] = "SELECT site_id, rubriques_text FROM sites_fts"


class BeSignalDetection(BaseModel):
    """Pure-Python native-PDF consultancy-demand signal extraction result."""

    model_config = ConfigDict(frozen=True)

    be_command_required: bool = False
    matched_signals: tuple[str, ...] = ()
    sanitized_excerpt: str | None = None
    private_named_consultancies: tuple[str, ...] = ()


class SignalEngineConfig(BaseModel):
    """Deterministic configuration for read-only ICPE outbound signal extraction."""

    model_config = ConfigDict(frozen=True)

    run_date: date
    window_days: int = Field(default=21, ge=1, le=365)
    min_score: int = Field(default=35, ge=0)
    max_items: int = Field(default=15, ge=1, le=100)
    per_angle_cap: int = Field(default=6, ge=1, le=50)
    shortlist_enrichment_cap: int = Field(default=25, ge=1, le=200)
    max_uncompressed_bytes: int = Field(default=MAX_SQLITE_GZ_UNCOMPRESSED_BYTES, ge=1024)


class SignalExtractionResult(BaseModel):
    """Complete output of a read-only outbound signal extraction run."""

    model_config = ConfigDict(frozen=True)

    run_date: date
    window_start: date
    window_days: int
    total_sites_scanned: int = Field(ge=0)
    fresh_sites_in_window: int = Field(ge=0)
    excluded_counts: dict[str, int] = Field(default_factory=dict)
    angle_counts: dict[str, int] = Field(default_factory=dict)
    signals: tuple[OutboundSignal, ...] = ()


@dataclass(frozen=True)
class _ActCandidate:
    """Internal raw enforcement act extracted from one ``sites`` catalog row."""

    site_id: str
    siret: str | None
    siren: str | None
    catalog_site_name: str
    municipality: str
    department_code: str
    is_metropolitan: bool
    regime: str
    is_seveso: bool
    seveso_status: str
    is_ied: bool
    priorite_nationale: bool
    rubriques: tuple[str, ...]
    enforcement_kind: str
    act_date: date
    pdf_url: str
    is_site_primary_pdf: bool
    is_lifted: bool
    primary_category: str
    deadline_date: date | None
    suspension_risk: bool
    nc_count: int
    top_nc_summary: str
    ai_summary: str
    ssp_signal: bool
    recent_inspections: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class _CollapsedSiteCandidate:
    """Internal deduplicated per-``site_id`` candidate collapsing multi-PDF acts."""

    primary: _ActCandidate
    extra_act_urls: tuple[str, ...]
    ssp_signal: bool
    siren_distinct_sites: int
    preliminary_score: int


def _parse_iso_date(raw: Any) -> date | None:
    """Parse strict ``YYYY-MM-DD`` calendar date strings, returning ``None`` if invalid."""
    if isinstance(raw, date):
        return raw
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if len(cleaned) < 10:
        return None
    prefix = cleaned[:10]
    if _ISO_DATE_RE.match(prefix) is None:
        return None
    try:
        return date.fromisoformat(prefix)
    except ValueError:
        return None


def _validate_georisques_pdf_url(raw: Any) -> str | None:
    """Allow strictly HTTPS PDF URLs on allow-listed Géorisques hosts."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None
    parsed = urlsplit(cleaned)
    if (
        parsed.scheme != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() not in ALLOWED_GEORISQUES_PDF_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
    ):
        return None
    return cleaned


def _clean_siret(raw: Any) -> str | None:
    """Return a validated 14-digit SIRET string or ``None``."""
    if raw is None:
        return None
    digits = re.sub(r"[\s.\-]", "", str(raw))
    return digits if _SIRET_RE.fullmatch(digits) else None


def _clean_siren(raw: Any, *, fallback_siret: str | None) -> str | None:
    """Return a validated 9-digit SIREN string, falling back to ``fallback_siret[:9]``."""
    if raw is not None:
        digits = re.sub(r"[\s.\-]", "", str(raw))
        if _SIREN_RE.fullmatch(digits):
            return digits
    return fallback_siret[:9] if fallback_siret is not None else None


def classify_enforcement_kind(doc_type: str, title: str) -> str:
    """Classify a Géorisques act type/title into a fine-grained enforcement kind.

    Args:
        doc_type: Normalized or raw act type label.
        title: Document filename or title.

    Returns:
        One of ``LEVEE``, ``URGENCE``, ``CONSERVATOIRE``, ``SANCTION``, ``APMD``,
        or ``NON_ENFORCEMENT``.
    """
    haystack = normalize_ascii_text(f"{doc_type} {title}")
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


def detect_filename_ssp_signal(text: str) -> bool:
    """Return True when an act title, filename, or cue mentions SSP/PFAS/cessation.

    Args:
        text: Act title, filename, or category cue string.

    Returns:
        True when SSP/PFAS/cessation keywords match.
    """
    return bool(_FILENAME_SSP_RE.search(normalize_ascii_text(text)))


def is_readable_native_text(
    text: str,
    *,
    min_chars: int = 100,
    min_alpha_ratio: float = 0.50,
) -> bool:
    """Detect whether native PDF text is readable French/ASCII prose (not corrupted CMap).

    Pure-Python heuristic rejecting empty scanned PDFs and garbled ToUnicode
    CMaps so downstream zero-OCR scanning never false-positives on binary junk.

    Args:
        text: Native text extracted from a PDF.
        min_chars: Minimum non-whitespace character count required.
        min_alpha_ratio: Minimum fraction of non-whitespace characters that are letters.

    Returns:
        True when ``text`` looks like readable native prose.
    """
    stripped = "".join(ch for ch in text if not ch.isspace())
    if len(stripped) < min_chars:
        return False
    alpha_count = sum(1 for ch in stripped if ch.isalpha())
    return (alpha_count / len(stripped)) >= min_alpha_ratio


def detect_be_command_signal(native_text: str) -> BeSignalDetection:
    """Detect DREAL consultancy-order / SSP demand signals in native inspection text.

    Pure-Python helper (zero OCR, zero subprocess calls). Strips any incidental
    PII from matched excerpts and flags private consultancy names strictly for
    internal founder context (never published or exposed to prospects).

    Args:
        native_text: Native text extracted from an inspection PDF.

    Returns:
        ``BeSignalDetection`` carrying match flag, signal codes, sanitized excerpt,
        and internal consultancy names.
    """
    normalized = normalize_ascii_text(native_text)
    if not normalized:
        return BeSignalDetection()

    matched: list[str] = []
    first_excerpt: str | None = None
    for signal_name, pattern in _BE_COMMAND_PATTERNS:
        hit = pattern.search(normalized)
        if hit is None:
            continue
        matched.append(signal_name)
        if first_excerpt is None:
            start = max(0, hit.start() - 40)
            end = min(len(normalized), hit.end() + 55)
            first_excerpt = strip_incidental_pii(normalized[start:end].strip())[:180]

    # Case-sensitive short tokens (<= 3 chars like "ERM", "WSP") are checked against
    # uppercase occurrences in original text to avoid matching French prose substrings.
    consultancies: list[str] = []
    for name, pattern in _COMPILED_PRIVATE_BE:
        if len(name) <= 3:
            if re.search(
                r"(?<![A-Za-z])" + re.escape(name.upper()) + r"(?![A-Za-z])",
                native_text,
            ):
                consultancies.append(name)
        elif pattern.search(normalized):
            consultancies.append(name)

    return BeSignalDetection(
        be_command_required=bool(matched),
        matched_signals=tuple(matched),
        sanitized_excerpt=first_excerpt,
        private_named_consultancies=tuple(sorted(set(consultancies))),
    )


def scan_native_inspection_text(native_text: str | None) -> BeSignalDetection:
    """Validate native text readability and run zero-OCR ``BE_COMMAND_REQUIRED`` detection.

    Args:
        native_text: Native inspection PDF text, or ``None``.

    Returns:
        ``BeSignalDetection`` (negative when input is empty or unreadable/corrupted).
    """
    if not native_text or not is_readable_native_text(native_text):
        return BeSignalDetection()
    return detect_be_command_signal(native_text)


def _significant_operator_tokens(name: str) -> set[str]:
    """Extract normalized non-boilerplate tokens for operator name comparison."""
    raw_tokens = _TOKEN_RE.findall(normalize_ascii_text(name))
    filtered = {tok for tok in raw_tokens if len(tok) >= 2 and tok not in _OPERATOR_STOPWORDS}
    if filtered:
        return filtered
    return {tok for tok in raw_tokens if len(tok) >= 2}


def has_operator_name_overlap(catalog_site_name: str, dinum_legal_name: str | None) -> bool:
    """Return True when ``catalog_site_name`` and ``dinum_legal_name`` share meaningful tokens.

    Args:
        catalog_site_name: Establishment operator name from Géorisques catalog.
        dinum_legal_name: Legal entity name returned by DINUM, or ``None``.

    Returns:
        True when at least one significant normalized token overlaps (or when
        ``dinum_legal_name`` is absent).
    """
    if not dinum_legal_name or not dinum_legal_name.strip():
        return True
    left = _significant_operator_tokens(catalog_site_name)
    right = _significant_operator_tokens(dinum_legal_name)
    if not left or not right:
        return True
    return bool(left & right)


def detect_operator_mismatch(
    catalog_site_name: str,
    dinum_legal_name: str | None,
    open_establishments: int | None,
    *,
    etat_administratif: str | None = None,
) -> bool:
    """Detect whether DINUM points to a closed or mismatched legacy SIRET owner.

    Prevents site-name misattribution bugs (such as ``CARTOL INDUSTRIE`` on
    Géorisques resolving via a legacy SIRET to closed entity ``HEULIEZ SAS`` with
    ``0`` open establishments).

    Args:
        catalog_site_name: Current operator name from Géorisques catalog.
        dinum_legal_name: Legal denomination resolved from DINUM by SIREN.
        open_establishments: DINUM ``nombre_etablissements_ouverts`` count.
        etat_administratif: Optional DINUM administrative state (``"A"`` / ``"C"``).

    Returns:
        True when ``open_establishments == 0``, ``etat_administratif == "C"``, or
        normalized token overlap between both names is zero.
    """
    if open_establishments == 0 or etat_administratif == "C":
        return True
    if dinum_legal_name is None or not dinum_legal_name.strip():
        return False
    return not has_operator_name_overlap(catalog_site_name, dinum_legal_name)


def is_domain_suppressed(
    company_domain: str | None,
    suppressed_domains: frozenset[str],
) -> bool:
    """Return True when ``company_domain`` matches an active workspace domain.

    Matches exact normalized domains as well as subdomains of a suppressed root
    domain (e.g. ``fr.acme.com`` suppressed by ``acme.com``).

    Args:
        company_domain: Candidate corporate domain or ``None``.
        suppressed_domains: Active workspace domains that must not be cold-prospected.

    Returns:
        True if the domain should be suppressed.
    """
    normalized_candidate = normalize_domain_name(company_domain)
    if normalized_candidate is None or not suppressed_domains:
        return False
    if normalized_candidate.startswith("www."):
        normalized_candidate = normalized_candidate[4:]

    for raw_suppressed in suppressed_domains:
        sup = normalize_domain_name(raw_suppressed)
        if sup is None:
            continue
        if sup.startswith("www."):
            sup = sup[4:]
        if normalized_candidate == sup or normalized_candidate.endswith(f".{sup}"):
            return True
    return False


def is_low_wtp_noise(
    *,
    rubriques: Sequence[str],
    is_ied: bool,
    is_seveso: bool,
    priorite_nationale: bool,
    enforcement_kind: str,
    siren_site_count: int,
) -> str | None:
    """Return an exclusion code for mono-site low-WTP sectors, or ``None`` if eligible.

    Bypassed whenever a strong multi-site or high-severity regulatory signal is
    present (IED, Seveso, Priorité Nationale, URGENCE/SANCTION, or >= 2 sites).

    Args:
        rubriques: Normalized 4-digit ICPE rubrique codes.
        is_ied: Whether the site is subject to EU IED.
        is_seveso: Whether the site is Seveso (high or low threshold).
        priorite_nationale: Whether the site is marked Priorité Nationale.
        enforcement_kind: Fine-grained enforcement act kind.
        siren_site_count: Distinct enforcement sites under this SIREN.

    Returns:
        Exclusion reason string (``AGRI_ONLY_21XX``, ``QUARRY_ONLY_251X``,
        ``VHU_ONLY_2712``) or ``None``.
    """
    if (
        is_ied
        or is_seveso
        or priorite_nationale
        or enforcement_kind in ("URGENCE", "SANCTION")
        or siren_site_count >= 2
    ):
        return None
    rubs = set(rubriques)
    if not rubs:
        return None
    if all(code.startswith(NOISE_AGRI_PREFIX) for code in rubs):
        return "AGRI_ONLY_21XX"
    if rubs.issubset(NOISE_QUARRY_RUBRIQUES):
        return "QUARRY_ONLY_251X"
    if rubs == NOISE_VHU_RUBRIQUES:
        return "VHU_ONLY_2712"
    return None


def _verify_sqlite_header(db_path: Path) -> None:
    """Verify the 16-byte SQLite 3 magic header before opening a database."""
    try:
        with db_path.open("rb") as fh:
            header = fh.read(len(_SQLITE_MAGIC))
    except OSError as exc:
        msg = f"Failed to read SQLite catalog '{db_path.name}': {exc}"
        raise CatalogUnavailableError(msg) from exc
    if header != _SQLITE_MAGIC:
        msg = f"Invalid SQLite database header in '{db_path.name}'."
        raise CatalogUnavailableError(msg)


def _decompress_gzip_bounded(gz_path: Path, dest_path: Path, max_bytes: int) -> None:
    """Decompress a ``.sqlite.gz`` archive while enforcing a hard uncompressed byte cap."""
    total = 0
    try:
        with gzip.open(gz_path, "rb") as src, dest_path.open("wb") as dst:
            while chunk := src.read(65_536):
                total += len(chunk)
                if total > max_bytes:
                    msg = f"Decompressed SQLite catalog exceeded size limit ({max_bytes} bytes)."
                    raise CatalogUnavailableError(msg)
                dst.write(chunk)
    except CatalogUnavailableError:
        raise
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        msg = f"Failed to decompress gzip SQLite catalog '{gz_path.name}': {exc}"
        raise CatalogUnavailableError(msg) from exc


def _extract_rubrique_codes(raw_json: str, fts_rubriques_text: str) -> tuple[str, ...]:
    """Parse unique sorted 4-digit ICPE rubrique codes from JSON and FTS fallback."""
    codes: set[str] = set()
    try:
        items = json.loads(raw_json or "[]")
    except json.JSONDecodeError:
        items = []
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            match = _RUBRIQUE_4DIGIT_RE.match(str(item.get("code") or "").strip())
            if match is not None:
                codes.add(match.group(0))
    if not codes and fts_rubriques_text:
        for token in _RUBRIQUE_4DIGIT_TOKEN_RE.findall(fts_rubriques_text):
            codes.add(token)
    return tuple(sorted(codes))


def _extract_ocr_nc_metadata(
    raw_ncs_json: str,
    row_primary_category: str,
    row_deadline_date: date | None,
) -> tuple[str, date | None, int, str, bool]:
    """Extract pre-indexed OCR non-conformity fields at 0 EUR OCR cost."""
    try:
        parsed = json.loads(raw_ncs_json or "[]")
    except json.JSONDecodeError:
        parsed = []
    ncs = [item for item in parsed if isinstance(item, dict)] if isinstance(parsed, list) else []

    categories: set[str] = set()
    if row_primary_category:
        categories.add(row_primary_category)

    earliest_nc_deadline: date | None = None
    best_summary = ""
    best_rank = -1
    first_nc_category = ""

    for nc in ncs:
        cat = str(nc.get("category") or "").strip()
        if cat:
            categories.add(cat)
            if not first_nc_category:
                first_nc_category = cat
        dl = _parse_iso_date(nc.get("compliance_deadline_date"))
        if dl is not None and (earliest_nc_deadline is None or dl < earliest_nc_deadline):
            earliest_nc_deadline = dl
        summary = strip_incidental_pii(str(nc.get("summary") or "").strip())
        if summary:
            sev_rank = _NC_SEVERITY_RANK.get(str(nc.get("severity") or "").strip().upper(), 0)
            if sev_rank > best_rank:
                best_rank = sev_rank
                best_summary = summary[:1000]

    primary_category = row_primary_category or first_nc_category or "OTHER"
    deadline = row_deadline_date or earliest_nc_deadline
    has_ssp_category = bool(categories & _SSP_CATALOG_CATEGORIES)
    return primary_category, deadline, len(ncs), best_summary, has_ssp_category


def _row_to_act_candidates(
    row: sqlite3.Row,
    fts_rubriques_text: str,
) -> list[_ActCandidate]:
    """Convert one ``sites`` row from ``catalog.sqlite`` into enforcement act candidates."""
    site_id = str(row["site_id"] or "").strip()
    if not site_id:
        return []

    status_code = str(row["status_code"] or "NONE").strip().upper()
    dept = str(row["dept"] or "UNKNOWN").strip() or "UNKNOWN"
    is_metro = not dept.startswith(_DROM_DEPT_PREFIXES)
    seveso_status = str(row["seveso"] or "NON_SEVESO").strip().upper()
    is_seveso = seveso_status in ("SEUIL_HAUT", "SEUIL_BAS")
    rubriques = _extract_rubrique_codes(str(row["rubriques_json"] or "[]"), fts_rubriques_text)

    primary_category, deadline_date, nc_count, top_nc_summary, has_ssp_cat = (
        _extract_ocr_nc_metadata(
            str(row["ncs_json"] or "[]"),
            str(row["primary_category"] or "").strip(),
            _parse_iso_date(row["deadline_date"]),
        )
    )
    ai_summary = strip_incidental_pii(str(row["ai_summary"] or "").strip())[:4000]
    suspension_risk = bool(row["suspension_risk"])

    try:
        timeline_raw = json.loads(str(row["timeline_json"] or "[]"))
    except json.JSONDecodeError:
        timeline_raw = []
    timeline = (
        [ev for ev in timeline_raw if isinstance(ev, dict)]
        if isinstance(timeline_raw, list)
        else []
    )

    inspections: list[tuple[str, str]] = []
    seen_insp_urls: set[str] = set()
    lifting_dates: list[date] = []
    row_lifted = _parse_iso_date(row["lifted_date"])
    if row_lifted is not None:
        lifting_dates.append(row_lifted)

    enforcement_events: list[tuple[date, str, str, str]] = []
    for ev in timeline:
        ev_date = _parse_iso_date(ev.get("date"))
        ev_type = str(ev.get("act_type") or "").strip()
        ev_title = str(ev.get("title") or "").strip()
        valid_url = _validate_georisques_pdf_url(ev.get("source_pdf_url"))
        if ev_date is None or valid_url is None:
            continue

        if ev_type == "INSPECTION_REPORT":
            if valid_url not in seen_insp_urls:
                seen_insp_urls.add(valid_url)
                inspections.append((ev_date.isoformat(), valid_url))
            continue
        if ev_type == "LIFTING_ORDER":
            lifting_dates.append(ev_date)
            continue
        if ev_type == "SANCTION_FINE_OR_SUSPENSION":
            enforcement_events.append((ev_date, "SANCTION", ev_title, valid_url))
            continue
        if ev_type == "APMD_FORMAL_NOTICE":
            enforcement_events.append((ev_date, "APMD", ev_title, valid_url))
            continue
        kind = classify_enforcement_kind(ev_type, ev_title)
        if kind in DIGEST_ELIGIBLE_KINDS:
            enforcement_events.append((ev_date, kind, ev_title, valid_url))

    inspections.sort(key=lambda pair: (pair[0], pair[1]), reverse=True)
    recent_inspections = tuple(inspections[:2])

    primary_date = _parse_iso_date(row["act_date"])
    primary_url = _validate_georisques_pdf_url(row["pdf_url"])
    seen_event_urls = {item[3] for item in enforcement_events}
    if (
        status_code != "NONE"
        and primary_date is not None
        and primary_url is not None
        and primary_url not in seen_event_urls
    ):
        p_kind = "SANCTION" if status_code == "SANCTIONED" else "APMD"
        p_title = str(row["status_label"] or p_kind).strip()
        enforcement_events.append((primary_date, p_kind, p_title, primary_url))

    siret = _clean_siret(row["siret"])
    siren = _clean_siren(row["siren"], fallback_siret=siret)
    catalog_site_name = strip_incidental_pii(str(row["name"] or "").strip()) or site_id
    municipality = strip_incidental_pii(str(row["city"] or "").strip())
    regime = str(row["regime"] or "AUTORISATION").strip().upper() or "AUTORISATION"

    acts: list[_ActCandidate] = []
    seen_urls: set[str] = set()
    for ev_date, kind, title, url in enforcement_events:
        if url in seen_urls:
            continue
        seen_urls.add(url)
        is_lifted = (status_code == "LIFTED" and ev_date == primary_date) or any(
            ld >= ev_date for ld in lifting_dates
        )
        ssp_hit = has_ssp_cat or detect_filename_ssp_signal(title)
        acts.append(
            _ActCandidate(
                site_id=site_id,
                siret=siret,
                siren=siren,
                catalog_site_name=catalog_site_name,
                municipality=municipality,
                department_code=dept,
                is_metropolitan=is_metro,
                regime=regime,
                is_seveso=is_seveso,
                seveso_status=seveso_status,
                is_ied=bool(row["is_ied"]),
                priorite_nationale=bool(row["is_national_priority"]),
                rubriques=rubriques,
                enforcement_kind=kind,
                act_date=ev_date,
                pdf_url=url,
                is_site_primary_pdf=(primary_url is not None and url == primary_url),
                is_lifted=is_lifted,
                primary_category=primary_category,
                deadline_date=deadline_date,
                suspension_risk=suspension_risk,
                nc_count=nc_count,
                top_nc_summary=top_nc_summary,
                ai_summary=ai_summary,
                ssp_signal=ssp_hit,
                recent_inspections=recent_inspections,
            )
        )
    return acts


def _load_catalog_acts(
    catalog_path: Path,
    *,
    max_uncompressed_bytes: int = MAX_SQLITE_GZ_UNCOMPRESSED_BYTES,
) -> tuple[list[_ActCandidate], int]:
    """Read compiled ``catalog.sqlite`` or ``catalog.sqlite.gz`` strictly read-only.

    Returns:
        Tuple of ``(act_candidates, total_non_none_sites)``.
    """
    if not catalog_path.is_file():
        msg = f"SQLite catalog file not found: '{catalog_path.name}'."
        raise CatalogUnavailableError(msg)

    def _read_db(db_path: Path) -> tuple[list[_ActCandidate], int]:
        _verify_sqlite_header(db_path)
        uri = f"file:{quote(str(db_path.resolve()))}?mode=ro"
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(uri, uri=True)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            rows = conn.execute(_CATALOG_SITES_QUERY).fetchall()

            # Single linear pass over sites_fts for rows lacking detailed rubriques_json
            # avoids O(N^2) nested-loop joins on UNINDEXED sites_fts.site_id.
            missing_rub_ids = {
                str(r["site_id"]) for r in rows if str(r["rubriques_json"] or "[]").strip() == "[]"
            }
            fts_rubriques_by_site: dict[str, str] = {}
            if missing_rub_ids:
                for fts_row in conn.execute(_CATALOG_FTS_RUBRIQUES_QUERY):
                    sid = str(fts_row[0] or "")
                    if sid in missing_rub_ids:
                        fts_rubriques_by_site[sid] = str(fts_row[1] or "")
        except sqlite3.Error as exc:
            msg = f"Failed reading SQLite catalog '{catalog_path.name}': {exc}"
            raise CatalogUnavailableError(msg) from exc
        finally:
            if conn is not None:
                conn.close()

        loaded: list[_ActCandidate] = []
        for row in rows:
            sid = str(row["site_id"] or "")
            loaded.extend(_row_to_act_candidates(row, fts_rubriques_by_site.get(sid, "")))
        return loaded, len(rows)

    if catalog_path.name.lower().endswith(".gz"):
        with tempfile.TemporaryDirectory(prefix="vigilsite_outbound_cat_") as tmp_dir:
            extracted = Path(tmp_dir) / "catalog.sqlite"
            _decompress_gzip_bounded(catalog_path, extracted, max_bytes=max_uncompressed_bytes)
            return _read_db(extracted)
    return _read_db(catalog_path)


def _build_siren_site_history(
    acts: Iterable[_ActCandidate],
    as_of_date: date,
) -> dict[str, set[str]]:
    """Map each 9-digit SIREN to distinct ``site_id`` values dated ``<= as_of_date``."""
    history: dict[str, set[str]] = defaultdict(set)
    for act in acts:
        if not act.siren or _SIREN_RE.fullmatch(act.siren) is None:
            continue
        if act.enforcement_kind not in DIGEST_ELIGIBLE_KINDS:
            continue
        if act.act_date <= as_of_date:
            history[act.siren].add(act.site_id)
    return dict(history)


def _is_multi_site_corporate(corporate: DinumCorporateProfile | None) -> bool:
    """Return True when DINUM reports a multi-site GE/ETI corporate structure."""
    if corporate is None:
        return False
    if corporate.categorie_entreprise in ("GE", "ETI"):
        return True
    return (corporate.nombre_etablissements_ouverts or 0) >= 5


def score_signal(
    *,
    enforcement_kind: str,
    is_seveso: bool,
    is_ied: bool,
    priorite_nationale: bool,
    regime: str,
    rubriques: Sequence[str],
    suspension_risk: bool,
    ssp_signal: bool,
    be_command_required: bool,
    siren_site_count: int,
    corporate: DinumCorporateProfile | None,
    operator_mismatch: bool,
) -> tuple[int, tuple[str, ...], OutboundAngle]:
    """Compute deterministic priority score, reason tags, and primary outbound angle.

    When ``operator_mismatch`` is True, DINUM corporate attributes are never used
    to award multi-site HQ bonuses or route a mismatched/closed legacy SIRET owner
    into ``ANGLE_A_MULTI_SITE_HQ``.

    Returns:
        Tuple of ``(score, reason_tags, angle)``.
    """
    score = 0
    reasons: list[str] = []
    rubs = set(rubriques)

    effective_corporate = None if operator_mismatch else corporate
    effective_siren_count = 1 if operator_mismatch else siren_site_count

    if enforcement_kind in ("URGENCE", "SANCTION"):
        score += 40
        reasons.append(f"ACT_{enforcement_kind}")
    elif enforcement_kind == "CONSERVATOIRE":
        score += 30
        reasons.append("ACT_CONSERVATOIRE")

    if effective_siren_count >= 3:
        score += 35
        reasons.append("MULTI_SITE_SIREN_3PLUS")
    elif effective_siren_count == 2:
        score += 25
        reasons.append("MULTI_SITE_SIREN_2")
    elif _is_multi_site_corporate(effective_corporate):
        score += 15
        reasons.append("CORPORATE_MULTI_SITE_GROUP")

    if is_seveso:
        score += 30
        reasons.append("SEVESO")
    if be_command_required:
        score += 25
        reasons.append("BE_COMMAND_REQUIRED")
    if rubs & LOGISTICS_RUBRIQUES:
        score += 25
        reasons.append("LOGISTICS_1510")
    if is_ied:
        score += 20
        reasons.append("IED")
    if ssp_signal:
        score += 20
        reasons.append("SSP_SIGNAL")
    if priorite_nationale:
        score += 10
        reasons.append("PRIORITE_NATIONALE")
    if suspension_risk:
        score += 10
        reasons.append("SUSPENSION_RISK")
    if any(code.startswith(CHEM_HAZMAT_PREFIXES) for code in rubs):
        score += 10
        reasons.append("CHEM_HAZMAT")
    if regime == "AUTORISATION":
        score += 5
        reasons.append("REGIME_A")
    if operator_mismatch:
        reasons.append("OPERATOR_MISMATCH")

    is_ge_eti_multi = (
        effective_corporate is not None
        and effective_corporate.categorie_entreprise in ("GE", "ETI")
        and (effective_corporate.nombre_etablissements_ouverts or 0) >= 5
    )
    if effective_siren_count >= 2 or is_ge_eti_multi:
        angle: OutboundAngle = "ANGLE_A_MULTI_SITE_HQ"
    elif be_command_required or ssp_signal:
        angle = "ANGLE_C_SSP_DEMAND"
    elif rubs & LOGISTICS_RUBRIQUES:
        angle = "ANGLE_B_REIT_INSURANCE_1510"
    elif is_seveso or is_ied or enforcement_kind in ("URGENCE", "SANCTION"):
        angle = "ANGLE_B_INSURANCE_LAW_IED"
    else:
        angle = "WATCHLIST_OTHER"

    return score, tuple(reasons), angle


def _signal_sort_key(signal: OutboundSignal) -> tuple[int, int, str]:
    """Deterministic descending-score, newest-act-first, ascending-site_id sort key."""
    return (-signal.score, -signal.act_date.toordinal(), signal.site_id)


def select_diverse_top_k(
    signals: Sequence[OutboundSignal],
    *,
    max_items: int = 15,
    per_angle_cap: int = 6,
) -> tuple[OutboundSignal, ...]:
    """Select up to ``max_items`` signals with a first-pass per-angle diversity cap.

    Pass 1 caps each outbound angle at ``per_angle_cap`` so high-volume industrial
    angles never crowd out multi-site HQ or SSP demand signals. Pass 2 backfills
    any remaining slots strictly by descending score.

    Args:
        signals: Scored ``OutboundSignal`` candidates meeting ``min_score``.
        max_items: Hard maximum number of signals emitted.
        per_angle_cap: First-pass cap per ``OutboundAngle``.

    Returns:
        Deterministically ordered tuple of selected ``OutboundSignal`` instances.
    """
    ordered = sorted(signals, key=_signal_sort_key)
    chosen: list[OutboundSignal] = []
    deferred: list[OutboundSignal] = []
    angle_counts: Counter[str] = Counter()

    for sig in ordered:
        if len(chosen) >= max_items:
            break
        if angle_counts[sig.angle] < per_angle_cap:
            chosen.append(sig)
            angle_counts[sig.angle] += 1
        else:
            deferred.append(sig)

    for sig in deferred:
        if len(chosen) >= max_items:
            break
        chosen.append(sig)

    chosen.sort(key=_signal_sort_key)
    return tuple(chosen)


def _act_rank_key(
    act: _ActCandidate,
    *,
    siren_history: dict[str, set[str]],
    merged_ssp: bool,
) -> tuple[int, int, int, int, str]:
    """Rank acts within the same ``site_id`` so the strongest, freshest primary PDF wins."""
    s_count = len(siren_history.get(act.siren or "", set())) or 1
    p_score, _, _ = score_signal(
        enforcement_kind=act.enforcement_kind,
        is_seveso=act.is_seveso,
        is_ied=act.is_ied,
        priorite_nationale=act.priorite_nationale,
        regime=act.regime,
        rubriques=act.rubriques,
        suspension_risk=act.suspension_risk,
        ssp_signal=merged_ssp,
        be_command_required=False,
        siren_site_count=s_count,
        corporate=None,
        operator_mismatch=False,
    )
    return (
        -p_score,
        -_ENFORCEMENT_PRIORITY.get(act.enforcement_kind, 0),
        -act.act_date.toordinal(),
        0 if act.is_site_primary_pdf else 1,
        act.pdf_url,
    )


def _collapse_window_acts_by_site(
    acts: Sequence[_ActCandidate],
    *,
    siren_history: dict[str, set[str]],
    emitted_urls: frozenset[str],
    window_start: date,
    run_date: date,
    excluded: Counter[str],
) -> tuple[list[_CollapsedSiteCandidate], int]:
    """Filter window-eligible acts and enforce strict 1-slot-per-``site_id`` dedup."""
    acts_by_site: dict[str, list[_ActCandidate]] = defaultdict(list)

    for act in acts:
        if act.enforcement_kind not in DIGEST_ELIGIBLE_KINDS:
            excluded["NON_ELIGIBLE_KIND"] += 1
            continue
        if act.act_date < window_start or act.act_date > run_date:
            excluded["OUTSIDE_WINDOW"] += 1
            continue
        if act.is_lifted:
            excluded["LIFTED"] += 1
            continue
        if act.pdf_url in emitted_urls:
            excluded["ALREADY_EMITTED"] += 1
            continue
        acts_by_site[act.site_id].append(act)

    collapsed: list[_CollapsedSiteCandidate] = []
    fresh_sites_count = len(acts_by_site)

    for site_id in sorted(acts_by_site):
        site_acts = acts_by_site[site_id]
        merged_ssp = any(a.ssp_signal for a in site_acts)

        ordered_acts = sorted(
            site_acts,
            key=partial(_act_rank_key, siren_history=siren_history, merged_ssp=merged_ssp),
        )
        winner = ordered_acts[0]
        extra_urls = tuple(
            sorted({a.pdf_url for a in ordered_acts[1:] if a.pdf_url != winner.pdf_url})
        )
        if extra_urls:
            excluded["COLLAPSED_SAME_SITE_ACT"] += len(extra_urls)

        siren_count = len(siren_history.get(winner.siren or "", set())) or 1
        noise_reason = is_low_wtp_noise(
            rubriques=winner.rubriques,
            is_ied=winner.is_ied,
            is_seveso=winner.is_seveso,
            priorite_nationale=winner.priorite_nationale,
            enforcement_kind=winner.enforcement_kind,
            siren_site_count=siren_count,
        )
        if noise_reason is not None:
            excluded[noise_reason] += 1
            continue

        prelim_score, _, _ = score_signal(
            enforcement_kind=winner.enforcement_kind,
            is_seveso=winner.is_seveso,
            is_ied=winner.is_ied,
            priorite_nationale=winner.priorite_nationale,
            regime=winner.regime,
            rubriques=winner.rubriques,
            suspension_risk=winner.suspension_risk,
            ssp_signal=merged_ssp,
            be_command_required=False,
            siren_site_count=siren_count,
            corporate=None,
            operator_mismatch=False,
        )
        collapsed.append(
            _CollapsedSiteCandidate(
                primary=winner,
                extra_act_urls=extra_urls,
                ssp_signal=merged_ssp,
                siren_distinct_sites=siren_count,
                preliminary_score=prelim_score,
            )
        )

    collapsed.sort(
        key=lambda c: (-c.preliminary_score, -c.primary.act_date.toordinal(), c.primary.site_id)
    )
    return collapsed, fresh_sites_count


def extract_outbound_signals(
    catalog_path: Path,
    *,
    config: SignalEngineConfig,
    emitted_urls: frozenset[str] = frozenset(),
    suppressed_domains: frozenset[str] = frozenset(),
    dinum_enricher: Callable[[str], DinumCorporateProfile | None] | None = None,
    domain_resolver: Callable[[str | None, str], str | None] | None = None,
    native_text_provider: Callable[[str, tuple[tuple[str, str], ...]], str | None] | None = None,
) -> SignalExtractionResult:
    """Extract, deduplicate, enrich, filter, and rank outbound signals from ``catalog.sqlite[.gz]``.

    Args:
        catalog_path: Path to compiled ``catalog.sqlite`` or ``catalog.sqlite.gz``.
        config: ``SignalEngineConfig`` controlling window, thresholds, and caps.
        emitted_urls: Official PDF URLs already emitted in prior weekly runs.
        suppressed_domains: Active customer/pilot workspace domains to exclude.
        dinum_enricher: Optional callable resolving 9-digit SIREN to ``DinumCorporateProfile``.
        domain_resolver: Optional callable ``(siren, catalog_site_name) -> domain | None``.
        native_text_provider: Optional callable ``(site_id, recent_inspections) -> text | None``
            supplying pre-extracted native inspection text for zero-OCR BE signal scans.

    Returns:
        ``SignalExtractionResult`` containing ranked, deduplicated ``OutboundSignal`` items.
    """
    window_start = config.run_date - timedelta(days=config.window_days)
    acts, total_sites_scanned = _load_catalog_acts(
        catalog_path, max_uncompressed_bytes=config.max_uncompressed_bytes
    )
    siren_history = _build_siren_site_history(acts, as_of_date=config.run_date)
    excluded: Counter[str] = Counter()

    collapsed, fresh_sites_in_window = _collapse_window_acts_by_site(
        acts,
        siren_history=siren_history,
        emitted_urls=emitted_urls,
        window_start=window_start,
        run_date=config.run_date,
        excluded=excluded,
    )

    shortlist: list[_CollapsedSiteCandidate] = []
    for item in collapsed:
        must_keep = item.primary.enforcement_kind in ("URGENCE", "SANCTION") or item.ssp_signal
        if len(shortlist) < config.shortlist_enrichment_cap or must_keep:
            shortlist.append(item)

    scored_signals: list[OutboundSignal] = []
    for item in shortlist:
        act = item.primary
        corporate: DinumCorporateProfile | None = None
        if dinum_enricher is not None and act.siren is not None:
            corporate = dinum_enricher(act.siren)

        # Corporate eligibility guards (EI 1000, public 7xxx, offline SIREN 1/2 fallback).
        if corporate is not None:
            if corporate.is_individual_enterprise:
                excluded["EXCLUDED_EI_1000"] += 1
                continue
            if corporate.is_public_entity:
                excluded["EXCLUDED_PUBLIC_ENTITY_7XXX"] += 1
                continue
        elif act.siren is not None and act.siren.startswith(("1", "2")):
            excluded["EXCLUDED_PUBLIC_SIREN_FALLBACK"] += 1
            continue

        mismatch = False
        if corporate is not None:
            mismatch = detect_operator_mismatch(
                act.catalog_site_name,
                corporate.nom_complet,
                corporate.nombre_etablissements_ouverts,
                etat_administratif=corporate.etat_administratif,
            )
            same_entity = has_operator_name_overlap(act.catalog_site_name, corporate.nom_complet)
            # Exclude a genuinely closed entity when Géorisques and DINUM agree on the operator
            # and there is no SSP/cessation consultancy signal; retain mismatched legacy SIRETs
            # (like CARTOL INDUSTRIE -> HEULIEZ SAS) with operator_mismatch=True.
            if corporate.etat_administratif == "C" and same_entity and not item.ssp_signal:
                excluded["EXCLUDED_CLOSED_ENTITY"] += 1
                continue

        raw_domain = (
            domain_resolver(act.siren, act.catalog_site_name)
            if domain_resolver is not None
            else None
        )
        company_domain = normalize_domain_name(raw_domain)
        if is_domain_suppressed(company_domain, suppressed_domains):
            excluded["SUPPRESSED_WORKSPACE_DOMAIN"] += 1
            continue

        be_detection = BeSignalDetection()
        if native_text_provider is not None and act.recent_inspections:
            native_text = native_text_provider(act.site_id, act.recent_inspections)
            be_detection = scan_native_inspection_text(native_text)

        final_score, reasons, angle = score_signal(
            enforcement_kind=act.enforcement_kind,
            is_seveso=act.is_seveso,
            is_ied=act.is_ied,
            priorite_nationale=act.priorite_nationale,
            regime=act.regime,
            rubriques=act.rubriques,
            suspension_risk=act.suspension_risk,
            ssp_signal=item.ssp_signal,
            be_command_required=be_detection.be_command_required,
            siren_site_count=item.siren_distinct_sites,
            corporate=corporate,
            operator_mismatch=mismatch,
        )
        if final_score < config.min_score:
            excluded["BELOW_MIN_SCORE"] += 1
            continue

        scored_signals.append(
            OutboundSignal(
                site_id=act.site_id,
                siret=act.siret,
                siren=act.siren,
                catalog_site_name=act.catalog_site_name,
                dinum_legal_name=corporate.nom_complet if corporate is not None else None,
                operator_mismatch=mismatch,
                parent_company_name=(
                    None if mismatch or corporate is None else corporate.parent_company_name
                ),
                company_size=(
                    None if mismatch or corporate is None else corporate.categorie_entreprise
                ),
                open_establishments=(
                    corporate.nombre_etablissements_ouverts if corporate is not None else None
                ),
                company_domain=company_domain,
                municipality=act.municipality,
                department_code=act.department_code,
                is_metropolitan=act.is_metropolitan,
                regime=act.regime,
                is_seveso=act.is_seveso,
                seveso_status=act.seveso_status,
                is_ied=act.is_ied,
                priorite_nationale=act.priorite_nationale,
                rubriques=act.rubriques,
                enforcement_kind=act.enforcement_kind,
                act_date=act.act_date,
                primary_pdf_url=act.pdf_url,
                extra_act_urls=item.extra_act_urls,
                primary_category=act.primary_category,
                deadline_date=act.deadline_date,
                suspension_risk=act.suspension_risk,
                nc_count=act.nc_count,
                top_nc_summary=act.top_nc_summary,
                ai_summary=act.ai_summary,
                be_command_required=be_detection.be_command_required,
                be_command_excerpt=be_detection.sanitized_excerpt,
                private_named_consultancies=be_detection.private_named_consultancies,
                siren_distinct_sites_in_history=item.siren_distinct_sites,
                score=final_score,
                reasons=reasons,
                angle=angle,
            )
        )

    selected = select_diverse_top_k(
        scored_signals,
        max_items=config.max_items,
        per_angle_cap=config.per_angle_cap,
    )
    angle_counts: dict[str, int] = {
        str(angle): count for angle, count in sorted(Counter(sig.angle for sig in selected).items())
    }
    return SignalExtractionResult(
        run_date=config.run_date,
        window_start=window_start,
        window_days=config.window_days,
        total_sites_scanned=total_sites_scanned,
        fresh_sites_in_window=fresh_sites_in_window,
        excluded_counts=dict(sorted(excluded.items())),
        angle_counts=angle_counts,
        signals=selected,
    )


__all__ = [
    "CHEM_HAZMAT_PREFIXES",
    "DIGEST_ELIGIBLE_KINDS",
    "LOGISTICS_RUBRIQUES",
    "MAX_SQLITE_GZ_UNCOMPRESSED_BYTES",
    "NOISE_AGRI_PREFIX",
    "NOISE_QUARRY_RUBRIQUES",
    "NOISE_VHU_RUBRIQUES",
    "BeSignalDetection",
    "SignalEngineConfig",
    "SignalExtractionResult",
    "classify_enforcement_kind",
    "detect_be_command_signal",
    "detect_filename_ssp_signal",
    "detect_operator_mismatch",
    "extract_outbound_signals",
    "has_operator_name_overlap",
    "is_domain_suppressed",
    "is_low_wtp_noise",
    "is_readable_native_text",
    "scan_native_inspection_text",
    "score_signal",
    "select_diverse_top_k",
]
