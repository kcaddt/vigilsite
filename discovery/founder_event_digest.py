"""Internal Weekly Founder Event-Driven Outbound Digest generator for VigilSite.

Run via ``PYTHONPATH=sample uv run python discovery/founder_event_digest.py ...``.

Consumes gitignored Georisques enforcement streams (``digest_candidates.jsonl``,
legacy ``manifest.jsonl``, or future daily-sync JSONL exports), applies strict
freshness, low-WTP noise, individual-enterprise (SIRENE 1000), and public-entity
(SIRENE 7xxx) exclusions, runs bounded DINUM corporate enrichment and zero-OCR
native-PDF ``BE_COMMAND_REQUIRED`` regex scanning, and emits a private weekly
Markdown + JSON founder triage brief under ``data/founder_digest/``.

Hard invariants:
- Strictly internal founder artifact (never exposed publicly, never sent directly
  to prospects, outputs written strictly to gitignored paths).
- Zero Vertex/Gemini OCR spend: scanned or corrupted-CMap PDFs are skipped cleanly.
- Zero PII: strips incidental personal contact details and fails closed if an
  email address or French phone number appears in rendered output.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
import tempfile
import time
import unicodedata
import urllib.parse
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from census_2026 import (
    DIGEST_ELIGIBLE_KINDS,
    DigestCandidate,
    _digest_candidate_from_dict,
    classify_enforcement_kind,
)
from enrich_history import is_readable_native_text
from extract_sample import GeminiExtractionError, _extract_native_pdf_text, strip_pii
from probe_and_fetch import (
    RECHERCHE_ENTREPRISES_URL,
    PdfInspectionError,
    PdfMetrics,
    UpstreamApiError,
    _http_get_json,
    count_pii_hits,
    download_pdf,
    inspect_pdf,
    safe_resolve_under,
    validate_pdf_url,
)

OutboundAngle = Literal[
    "ANGLE_A_MULTI_SITE_HQ",
    "ANGLE_B_REIT_INSURANCE_1510",
    "ANGLE_B_INSURANCE_LAW_IED",
    "ANGLE_C_SSP_DEMAND",
    "WATCHLIST_OTHER",
]

PdfScanStatus = Literal[
    "NATIVE_HIT",
    "NATIVE_NO_HIT",
    "SCANNED_SKIPPED",
    "CORRUPTED_CMAP_SKIPPED",
    "NO_INSPECTION_URL",
    "NOT_CHECKED",
    "ERROR",
]

DEFAULT_STATE_FILE = Path("data/founder_digest/digest_state.json")
DEFAULT_OUT_DIR = Path("data/founder_digest")
DEFAULT_PDF_CACHE_DIR = Path("data/founder_digest/inspections_cache")
DEFAULT_DINUM_CACHE_FILE = Path("data/founder_digest/dinum_cache.json")
DINUM_CACHE_TTL_DAYS = 30
# Real 58,160-site FTS5 production catalog.sqlite.gz (~33 MiB) decompresses to ~259 MiB.
MAX_SQLITE_GZ_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
_SQLITE_MAGIC = b"SQLite format 3\x00"
_DROM_DEPT_PREFIXES: tuple[str, ...] = ("971", "972", "973", "974", "976")
_SSP_CATALOG_CATEGORIES: frozenset[str] = frozenset(
    {"SOIL_GROUNDWATER", "PFAS_HAZARDOUS_SUBSTANCES"}
)
_RUBRIQUE_4DIGIT_RE = re.compile(r"^\d{4}")
_RUBRIQUE_4DIGIT_TOKEN_RE = re.compile(r"(?<!\d)\d{4}(?!\d)")
_CATALOG_SITES_QUERY = (
    "SELECT site_id, siret, siren, name, city, dept, regime, seveso, "
    "is_ied, is_national_priority, act_date, status_code, status_label, "
    "lifted_date, sanction_date, primary_category, pdf_url, pdf_doc_id, "
    "georisques_date_maj, rubriques_json, ncs_json, timeline_json "
    "FROM sites "
    "WHERE status_code != 'NONE'"
)
_CATALOG_FTS_RUBRIQUES_QUERY = "SELECT site_id, rubriques_text FROM sites_fts"

NOISE_AGRI_PREFIX = "21"
NOISE_QUARRY_RUBRIQUES: frozenset[str] = frozenset({"2510", "2515", "2516", "2517"})
NOISE_VHU_RUBRIQUES: frozenset[str] = frozenset({"2712"})
LOGISTICS_RUBRIQUES: frozenset[str] = frozenset({"1510", "1511"})
CHEM_HAZMAT_PREFIXES: tuple[str, ...] = ("34", "41", "43", "45", "47", "48")

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SIREN_RE = re.compile(r"^\d{9}$")
_WHITESPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_ENFORCEMENT_PRIORITY: dict[str, int] = {
    "URGENCE": 4,
    "SANCTION": 3,
    "CONSERVATOIRE": 2,
    "APMD": 1,
}
# French legal-form boilerplate excluded from operator name overlap comparisons
# so two unrelated entities sharing "SAS" or "SOCIETE" never falsely match.
_OPERATOR_STOPWORDS: frozenset[str] = frozenset(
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
# Matches formatted French phone numbers (+33 or separator-delimited pairs) in full text
# without false-positiving on 10-digit GUNenv codeAIOT IDs like "0100002660".
_FORMATTED_FRENCH_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+33\s*[1-9](?:[\s.-]?\d{2}){4}|0[1-9](?:[\s.-]\d{2}){4})(?!\d)"
)

# Corporate executive roles eligible for parent holding resolution (excludes statutory
# auditors such as Commissaire aux comptes and non-executive supervisory boards).
_PARENT_EXEC_ROLES: tuple[str, ...] = ("president", "gerant", "associe indefiniment responsable")
_PARENT_EXCLUDED_ROLES: tuple[str, ...] = ("commissaire", "conseil de surveillance")

_FILENAME_SSP_RE = re.compile(
    r"(plan.?gestion|pollut|diag.?e.?sout|eaux.?sout|sols?.?pollu|"
    r"piezo|pfas|cessation|remise.?en.?etat|tierce.?expert|rehabilit)",
    re.IGNORECASE,
)

# High-precision BE_COMMAND_REQUIRED patterns audited on 288 native DREAL inspection PDFs.
# Space-collapsed ASCII text prevents pdftotext column/line-break misses while strictly
# excluding VOC solvent plans ("plan de gestion des solvants"), boiler OTNOC plans,
# and generic hardware-maintenance vendors ("prestataire").
_BE_COMMAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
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
# Deliberately excludes periodic control bodies (Apave, Dekra, Veritas, Socotec, SGS)
# and normative/public institutes (CNPP, INERIS, BRGM).
_PRIVATE_BE_NAMES: tuple[str, ...] = (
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

_COMPILED_PRIVATE_BE: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (
        name,
        re.compile(
            r"(?<![a-z])" + re.escape(name) + r"(?![a-z])",
            0 if len(name) <= 3 else re.IGNORECASE,
        ),
    )
    for name in _PRIVATE_BE_NAMES
)

_ANGLE_LABELS_FR: dict[OutboundAngle, str] = {
    "ANGLE_A_MULTI_SITE_HQ": "Angle A : Groupes multi-sites (Direction HSE Siege)",
    "ANGLE_C_SSP_DEMAND": "Angle C : Signaux SSP / Demande de bureau d'etudes",
    "ANGLE_B_REIT_INSURANCE_1510": "Angle B : Logistique 1510 (Foncieres et Assureurs)",
    "ANGLE_B_INSURANCE_LAW_IED": "Angle B : Risques majeurs Seveso / IED / Urgence",
    "WATCHLIST_OTHER": "Veille complementaire",
}

_ANGLE_CUES_FR: dict[OutboundAngle, str] = {
    "ANGLE_A_MULTI_SITE_HQ": (
        "Approcher la Direction HSE / Risques du siege sur la visibilite multi-sites "
        "et la consolidation des echeances DREAL."
    ),
    "ANGLE_C_SSP_DEMAND": (
        "Exemple concret de prescription DREAL declenchant un besoin d'etude SSP / BE "
        "(a partager en contexte public avec les dirigeants de cabinets SSP)."
    ),
    "ANGLE_B_REIT_INSURANCE_1510": (
        "Utiliser strictement comme exemple public recent sur entrepots 1510 "
        "(sauf lien proprietaire/locataire formellement verifie)."
    ),
    "ANGLE_B_INSURANCE_LAW_IED": (
        "Utiliser comme exemple public recent d'arrete industriel complexe "
        "(assureurs, courtiers, avocats environnement)."
    ),
    "WATCHLIST_OTHER": "A qualifier manuellement avant toute approche.",
}


class DigestError(Exception):
    """Raised on invalid digest input, unsafe output path, or PII/policy violation."""


@dataclass(frozen=True)
class DinumCorporateProfile:
    """Zero-PII corporate entity profile fetched from recherche-entreprises.api.gouv.fr."""

    siren: str
    nom_complet: str | None
    nature_juridique: str | None
    categorie_entreprise: str | None
    nombre_etablissements_ouverts: int | None
    activite_principale: str | None
    etat_administratif: str | None
    parent_company_name: str | None
    is_individual_enterprise: bool
    is_public_entity: bool


@dataclass(frozen=True)
class BeSignalResult:
    """Zero-OCR native-PDF regex detection result for consultancy demand signals."""

    flag_be_command_required: bool
    matched_signals: tuple[str, ...]
    source_inspection_date: str | None
    source_inspection_url: str | None
    sanitized_excerpt: str | None
    private_named_consultancies: tuple[str, ...]
    pdf_status: PdfScanStatus


@dataclass(frozen=True)
class DigestItem:
    """Single scored, verified, and enriched signal emitted in the weekly digest."""

    rank: int
    score: int
    angle: OutboundAngle
    reasons: tuple[str, ...]
    candidate: DigestCandidate
    siren_distinct_sites_in_history: int
    corporate: DinumCorporateProfile | None
    be_signal: BeSignalResult
    filename_ssp_signal: bool
    extra_act_urls: tuple[str, ...] = ()
    catalog_site_name: str | None = None
    dinum_legal_name: str | None = None
    operator_mismatch: bool = False


@dataclass(frozen=True)
class DigestConfig:
    """Deterministic configuration for weekly digest generation."""

    run_date: date
    window_days: int = 21
    min_score: int = 35
    max_items: int = 15
    shortlist_enrichment_cap: int = 25
    per_angle_cap: int = 6
    enable_dinum_enrichment: bool = True
    enable_be_pdf_scan: bool = True
    seed_state_only: bool = False
    dinum_interval_s: float = 0.22
    pdf_interval_s: float = 1.05


@dataclass(frozen=True)
class WeeklyFounderDigest:
    """Complete weekly digest artifact payload."""

    run_date: str
    window_start: str
    window_days: int
    input_total_rows: int
    window_fresh_rows: int
    excluded_counts: dict[str, int]
    selected_items: tuple[DigestItem, ...]
    angle_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the digest payload to a JSON-compatible dictionary."""
        return {
            "run_date": self.run_date,
            "window_start": self.window_start,
            "window_days": self.window_days,
            "input_total_rows": self.input_total_rows,
            "window_fresh_rows": self.window_fresh_rows,
            "excluded_counts": dict(self.excluded_counts),
            "angle_counts": dict(self.angle_counts),
            "selected_items": [
                {
                    "rank": item.rank,
                    "score": item.score,
                    "angle": item.angle,
                    "reasons": list(item.reasons),
                    "siren_distinct_sites_in_history": item.siren_distinct_sites_in_history,
                    "filename_ssp_signal": item.filename_ssp_signal,
                    "extra_act_urls": list(item.extra_act_urls),
                    "catalog_site_name": (
                        item.catalog_site_name or item.candidate.establishment_name
                    ),
                    "dinum_legal_name": (
                        item.dinum_legal_name
                        if item.dinum_legal_name is not None
                        else (item.corporate.nom_complet if item.corporate else None)
                    ),
                    "operator_mismatch": item.operator_mismatch,
                    "candidate": item.candidate.to_dict(),
                    "corporate": asdict(item.corporate) if item.corporate else None,
                    "be_signal": {
                        **asdict(item.be_signal),
                        "matched_signals": list(item.be_signal.matched_signals),
                        "private_named_consultancies": list(
                            item.be_signal.private_named_consultancies
                        ),
                    },
                }
                for item in self.selected_items
            ],
        }


def _normalize_ascii(text: str) -> str:
    """Fold French accents to lowercase ASCII and collapse all whitespace."""
    folded = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()
    return _WHITESPACE_RE.sub(" ", folded).strip()


def _significant_operator_tokens(name: str) -> set[str]:
    """Extract normalized non-boilerplate tokens for operator name comparison."""
    raw_tokens = _TOKEN_RE.findall(_normalize_ascii(name))
    filtered = {tok for tok in raw_tokens if len(tok) >= 2 and tok not in _OPERATOR_STOPWORDS}
    if filtered:
        return filtered
    return {tok for tok in raw_tokens if len(tok) >= 2}


def has_operator_name_overlap(
    catalog_site_name: str,
    dinum_legal_name: str | None,
) -> bool:
    """Return True when ``catalog_site_name`` and ``dinum_legal_name`` share meaningful tokens."""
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
    """Detect whether DINUM resolves a legacy SIRET to a closed or mismatched entity.

    Guards against site-name overwrite bugs such as ``0007201587``
    (Georisques ``CARTOL INDUSTRIE`` vs legacy closed SIRET owner ``HEULIEZ SAS``).
    """
    if open_establishments == 0 or etat_administratif == "C":
        return True
    if dinum_legal_name is None or not dinum_legal_name.strip():
        return False
    return not has_operator_name_overlap(catalog_site_name, dinum_legal_name)


def _parse_iso_date(raw: str | None) -> date | None:
    """Parse a strict ``YYYY-MM-DD`` date string, returning None on malformed values."""
    if not raw or not _ISO_DATE_RE.match(raw):
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def _empty_be_signal(status: PdfScanStatus = "NOT_CHECKED") -> BeSignalResult:
    """Construct a negative ``BeSignalResult`` with the given status."""
    return BeSignalResult(
        flag_be_command_required=False,
        matched_signals=(),
        source_inspection_date=None,
        source_inspection_url=None,
        sanitized_excerpt=None,
        private_named_consultancies=(),
        pdf_status=status,
    )


def _is_sqlite_catalog_path(path: Path) -> bool:
    """Return True when ``path`` has a SQLite or gzipped SQLite extension."""
    low = path.name.lower()
    return low.endswith((".sqlite", ".db", ".sqlite3", ".sqlite.gz", ".db.gz", ".sqlite3.gz"))


def _verify_sqlite_header(db_path: Path) -> None:
    """Confirm that ``db_path`` starts with the 16-byte SQLite 3 magic header."""
    try:
        with db_path.open("rb") as fh:
            header = fh.read(len(_SQLITE_MAGIC))
    except OSError as exc:
        raise DigestError(f"Failed to read SQLite file {db_path.name}: {exc}") from exc
    if header != _SQLITE_MAGIC:
        raise DigestError(f"Invalid SQLite database header in {db_path.name}.")


def _decompress_gzip_bounded(gz_path: Path, dest_path: Path, max_bytes: int) -> None:
    """Decompress a ``.sqlite.gz`` archive with a strict uncompressed byte cap."""
    total = 0
    try:
        with gzip.open(gz_path, "rb") as src, dest_path.open("wb") as dst:
            while chunk := src.read(65_536):
                total += len(chunk)
                if total > max_bytes:
                    raise DigestError(
                        f"Decompressed SQLite catalog exceeded size limit ({max_bytes} bytes)."
                    )
                dst.write(chunk)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise DigestError(f"Failed to decompress gzip SQLite catalog {gz_path.name}: {exc}") from (
            exc
        )


def _extract_rubrique_codes_from_catalog(
    raw_json: str,
    rubriques_text: str = "",
) -> tuple[str, ...]:
    """Parse unique sorted 4-digit ICPE rubrique codes from JSON and FTS fallback text."""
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
            if match:
                codes.add(match.group(0))
    # Fallback to sites_fts.rubriques_text when catalog rows omitted rubriques_detailed
    # (in that case builder.py writes only pure rubrique codes, including 1978 solvents).
    if not codes and rubriques_text:
        for token in _RUBRIQUE_4DIGIT_TOKEN_RE.findall(rubriques_text):
            codes.add(token)
    return tuple(sorted(codes))


def _ssp_category_suffix(primary_category: str, ncs_json: str) -> str:
    """Return a clean French SSP/PFAS cue suffix when pre-extracted categories match."""
    categories: set[str] = set()
    if primary_category in _SSP_CATALOG_CATEGORIES:
        categories.add(primary_category)
    try:
        items = json.loads(ncs_json or "[]")
    except json.JSONDecodeError:
        items = []
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict):
                cat = str(item.get("category") or "")
                if cat in _SSP_CATALOG_CATEGORIES:
                    categories.add(cat)
    tags: list[str] = []
    if "SOIL_GROUNDWATER" in categories:
        tags.append("sols/eaux souterraines")
    if "PFAS_HAZARDOUS_SUBSTANCES" in categories:
        tags.append("PFAS")
    return f" ({', '.join(tags)})" if tags else ""


def _catalog_row_to_candidates(
    row: sqlite3.Row,
    fts_rubriques_text: str = "",
) -> list[DigestCandidate]:
    """Convert one ``sites`` row from ``catalog.sqlite`` into ``DigestCandidate`` records."""
    site_id = str(row["site_id"] or "").strip()
    if not site_id:
        return []

    status_code = str(row["status_code"] or "NONE").strip().upper()
    dept = str(row["dept"] or "UNKNOWN").strip() or "UNKNOWN"
    is_metro = not dept.startswith(_DROM_DEPT_PREFIXES)
    seveso_status = str(row["seveso"] or "NON_SEVESO").strip().upper()
    is_seveso = seveso_status in ("SEUIL_HAUT", "SEUIL_BAS")
    rubriques = _extract_rubrique_codes_from_catalog(
        str(row["rubriques_json"] or "[]"),
        fts_rubriques_text,
    )
    ssp_suffix = _ssp_category_suffix(
        str(row["primary_category"] or ""), str(row["ncs_json"] or "[]")
    )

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
    lifting_dates: list[str] = []
    sanction_dates: list[str] = []
    if row["lifted_date"]:
        lifting_dates.append(str(row["lifted_date"]))
    if row["sanction_date"]:
        sanction_dates.append(str(row["sanction_date"]))

    enforcement_events: list[tuple[str, str, str, str, str]] = []
    for ev in timeline:
        ev_date = str(ev.get("date") or "").strip()
        ev_type = str(ev.get("act_type") or "").strip()
        ev_title = str(ev.get("title") or "").strip()
        raw_url = str(ev.get("source_pdf_url") or "").strip()
        if not ev_date or not raw_url:
            continue
        try:
            valid_url = validate_pdf_url(raw_url)
        except UpstreamApiError:
            continue

        if ev_type == "INSPECTION_REPORT":
            if valid_url not in seen_insp_urls:
                seen_insp_urls.add(valid_url)
                inspections.append((ev_date, valid_url))
            continue
        if ev_type == "LIFTING_ORDER":
            lifting_dates.append(ev_date)
            continue
        if ev_type == "SANCTION_FINE_OR_SUSPENSION":
            sanction_dates.append(ev_date)
            enforcement_events.append((ev_date, "SANCTION", ev_type, ev_title, valid_url))
            continue
        if ev_type == "APMD_FORMAL_NOTICE":
            enforcement_events.append((ev_date, "APMD", ev_type, ev_title, valid_url))
            continue
        kind = classify_enforcement_kind(ev_type, ev_title)
        if kind in DIGEST_ELIGIBLE_KINDS:
            enforcement_events.append((ev_date, kind, ev_type, ev_title, valid_url))

    inspections.sort(key=lambda pair: (pair[0], pair[1]), reverse=True)
    recent_inspections = tuple(inspections[:2])

    # Include primary site-level enforcement act when not already present in timeline.
    seen_event_urls = {item[4] for item in enforcement_events}
    primary_date = str(row["act_date"] or "").strip()
    primary_url_raw = str(row["pdf_url"] or "").strip()
    if status_code != "NONE" and primary_date and primary_url_raw:
        try:
            primary_url = validate_pdf_url(primary_url_raw)
        except UpstreamApiError:
            primary_url = ""
        if primary_url and primary_url not in seen_event_urls:
            p_kind = "SANCTION" if status_code == "SANCTIONED" else "APMD"
            p_act_type = (
                "SANCTION_FINE_OR_SUSPENSION" if p_kind == "SANCTION" else "APMD_FORMAL_NOTICE"
            )
            p_title = str(row["status_label"] or p_kind).strip()
            enforcement_events.append((primary_date, p_kind, p_act_type, p_title, primary_url))

    siret = str(row["siret"]).strip() if row["siret"] else None
    siren = str(row["siren"]).strip() if row["siren"] else (siret[:9] if siret else None)
    est_name = str(row["name"] or "").strip() or None
    municipality = str(row["city"] or "").strip() or None
    date_maj = str(row["georisques_date_maj"]).strip() if row["georisques_date_maj"] else None

    out: list[DigestCandidate] = []
    for ev_date, kind, act_type, title, url in enforcement_events:
        doc_id = (
            str(row["pdf_doc_id"]).strip()
            if row["pdf_doc_id"] and url == primary_url_raw
            else f"url-{hashlib.sha256(url.encode('utf-8')).hexdigest()[:12]}"
        )
        base_title = title or kind
        nom_fichier = f"{base_title}{ssp_suffix}" if ssp_suffix else base_title
        has_lifting = (status_code == "LIFTED" and ev_date == primary_date) or any(
            ld >= ev_date for ld in lifting_dates
        )
        has_sanction = status_code == "SANCTIONED" or any(sd >= ev_date for sd in sanction_dates)
        out.append(
            DigestCandidate(
                site_id=site_id,
                regime=str(row["regime"] or "UNKNOWN").strip().upper(),
                siret=siret,
                siren=siren,
                establishment_name=est_name,
                municipality=municipality,
                department_code=dept,
                is_metropolitan=is_metro,
                is_seveso=is_seveso,
                seveso_status=seveso_status,
                is_ied=bool(row["is_ied"]),
                priorite_nationale=bool(row["is_national_priority"]),
                rubriques=rubriques,
                document_id=doc_id,
                nom_fichier=nom_fichier,
                type_fichier=act_type,
                enforcement_kind=kind,
                act_type=act_type,
                act_date=ev_date,
                url=url,
                georisques_date_maj=date_maj,
                site_has_later_lifting=has_lifting,
                site_has_later_sanction=has_sanction,
                recent_inspections=recent_inspections,
            )
        )
    return out


def load_candidates_from_sqlite(
    path: Path,
    max_uncompressed_bytes: int = MAX_SQLITE_GZ_UNCOMPRESSED_BYTES,
) -> list[DigestCandidate]:
    """Load deduplicated ``DigestCandidate`` records read-only from ``catalog.sqlite[.gz]``.

    Args:
        path: Path to a compiled ``catalog.sqlite`` or gzipped ``catalog.sqlite.gz``.
        max_uncompressed_bytes: Hard decompression cap protecting against gzip bombs.

    Returns:
        Deduplicated list of ``DigestCandidate`` records sorted deterministically.

    Raises:
        DigestError: If the file is missing, exceeds size limits, has an invalid
            SQLite header, or fails read-only querying.
    """
    if not path.is_file():
        raise DigestError(f"SQLite catalog file not found: {path.name}")

    def _read_db(db_path: Path) -> list[DigestCandidate]:
        _verify_sqlite_header(db_path)
        uri = f"file:{urllib.parse.quote(str(db_path.resolve()))}?mode=ro"
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(uri, uri=True)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            rows = conn.execute(_CATALOG_SITES_QUERY).fetchall()
            # Avoid joining on UNINDEXED sites_fts.site_id (O(N^2) nested loop on 58k sites);
            # fetch FTS fallback text in a single linear pass only for sites missing detailed JSON.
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
            raise DigestError(f"Failed reading SQLite catalog {path.name}: {exc}") from exc
        finally:
            if conn is not None:
                conn.close()

        seen: set[tuple[str, str]] = set()
        loaded: list[DigestCandidate] = []
        for row in rows:
            sid = str(row["site_id"] or "")
            for cand in _catalog_row_to_candidates(
                row, fts_rubriques_text=fts_rubriques_by_site.get(sid, "")
            ):
                key = (cand.site_id, cand.url)
                if key not in seen:
                    seen.add(key)
                    loaded.append(cand)
        return sorted(loaded, key=lambda c: (c.act_date, c.site_id, c.url))

    if path.name.lower().endswith(".gz"):
        with tempfile.TemporaryDirectory(prefix="vigilsite_catalog_") as tmp_dir:
            extracted = Path(tmp_dir) / "catalog.sqlite"
            _decompress_gzip_bounded(path, extracted, max_bytes=max_uncompressed_bytes)
            return _read_db(extracted)
    return _read_db(path)


def load_candidates(paths: Sequence[Path]) -> list[DigestCandidate]:
    """Load and deduplicate digest candidates from JSONL or SQLite catalog inputs.

    Supports ``catalog.sqlite`` / ``catalog.sqlite.gz`` compiled by
    ``vigilsite.catalog.builder``, ``digest_candidates.jsonl`` sidecars, and
    legacy ``manifest.jsonl`` files. When duplicate ``(site_id, url)`` pairs
    appear across files, the first occurrence takes precedence.

    Args:
        paths: Ordered JSONL and/or SQLite file paths to load.

    Returns:
        Deduplicated list of ``DigestCandidate`` records sorted deterministically.

    Raises:
        DigestError: If no input paths exist or any file contains invalid data.
    """
    existing = [p for p in paths if p.is_file()]
    if not existing:
        raise DigestError("No existing candidate JSONL or SQLite input files provided.")

    seen: set[tuple[str, str]] = set()
    loaded: list[DigestCandidate] = []
    for path in existing:
        if _is_sqlite_catalog_path(path):
            for cand in load_candidates_from_sqlite(path):
                key = (cand.site_id, cand.url)
                if key not in seen:
                    seen.add(key)
                    loaded.append(cand)
            continue

        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise DigestError(f"Failed reading candidate file {path.name}: {exc}") from exc
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise DigestError(f"Invalid JSONL in {path.name}: {exc}") from exc
            if not isinstance(raw, dict):
                continue
            cand = _digest_candidate_from_dict(raw)
            key = (cand.site_id, cand.url)
            if key in seen:
                continue
            seen.add(key)
            loaded.append(cand)
    return sorted(loaded, key=lambda c: (c.act_date, c.site_id, c.url))


def build_siren_site_history(
    candidates: Iterable[DigestCandidate],
    as_of_date: date,
) -> dict[str, set[str]]:
    """Map each 9-digit SIREN to distinct ``site_id`` values observed on or before ``as_of_date``.

    Enforces strict zero-lookahead semantics so historical backtests and weekly
    production runs count only acts dated ``<= as_of_date``.

    Args:
        candidates: Stream of enforcement candidates across the rolling history.
        as_of_date: Inclusive cutoff date.

    Returns:
        Dictionary mapping ``siren -> set[site_id]``.
    """
    cutoff = as_of_date.isoformat()
    history: dict[str, set[str]] = defaultdict(set)
    for cand in candidates:
        if not cand.siren or not _SIREN_RE.match(cand.siren):
            continue
        if cand.enforcement_kind not in DIGEST_ELIGIBLE_KINDS:
            continue
        if cand.act_date <= cutoff:
            history[cand.siren].add(cand.site_id)
    return dict(history)


def is_low_wtp_noise(candidate: DigestCandidate, siren_site_count: int) -> str | None:
    """Return an exclusion code for mono-site low-WTP sectors, or None if eligible.

    Bypassed whenever the site carries a strong multi-site or regulatory severity
    signal (IED, Seveso, Priorite Nationale, URGENCE/SANCTION, or >= 2 sites).

    Args:
        candidate: Enforcement candidate under evaluation.
        siren_site_count: Distinct enforcement sites observed under this SIREN.

    Returns:
        Exclusion reason string (e.g. ``"AGRI_ONLY_21XX"``) or ``None``.
    """
    if (
        candidate.is_ied
        or candidate.is_seveso
        or candidate.priorite_nationale
        or candidate.enforcement_kind in ("URGENCE", "SANCTION")
        or siren_site_count >= 2
    ):
        return None
    rubs = set(candidate.rubriques)
    if not rubs:
        return None
    if all(code.startswith(NOISE_AGRI_PREFIX) for code in rubs):
        return "AGRI_ONLY_21XX"
    if rubs.issubset(NOISE_QUARRY_RUBRIQUES):
        return "QUARRY_ONLY_251X"
    if rubs == NOISE_VHU_RUBRIQUES:
        return "VHU_ONLY_2712"
    return None


def detect_filename_ssp_signal(nom_fichier: str) -> bool:
    """Return True when the Georisques act filename indicates SSP/PFAS/cessation."""
    return bool(_FILENAME_SSP_RE.search(_normalize_ascii(nom_fichier)))


def detect_be_command_signal(
    native_text: str,
) -> tuple[bool, tuple[str, ...], str | None, tuple[str, ...]]:
    """Detect DREAL consultancy-order / SSP signals in readable native inspection text.

    Args:
        native_text: Native text extracted from a readable DREAL PDF (never OCR'd).

    Returns:
        Tuple of ``(flag_be_command_required, matched_signals, sanitized_excerpt,
        private_named_consultancies)``.
    """
    normalized = _normalize_ascii(native_text)
    if not normalized:
        return False, (), None, ()

    matched: list[str] = []
    first_excerpt: str | None = None
    for signal_name, pattern in _BE_COMMAND_PATTERNS:
        hit = pattern.search(normalized)
        if not hit:
            continue
        matched.append(signal_name)
        if first_excerpt is None:
            start = max(0, hit.start() - 40)
            end = min(len(normalized), hit.end() + 55)
            first_excerpt = strip_pii(normalized[start:end].strip())[:180]

    # Case-sensitive short tokens (<= 3 chars like "erm", "wsp") are tested against
    # original upper-cased words to prevent matching inside unrelated French words.
    consultancies: list[str] = []
    for name, pattern in _COMPILED_PRIVATE_BE:
        if len(name) <= 3:
            if re.search(r"(?<![A-Za-z])" + re.escape(name.upper()) + r"(?![A-Za-z])", native_text):
                consultancies.append(name)
        elif pattern.search(normalized):
            consultancies.append(name)

    return bool(matched), tuple(matched), first_excerpt, tuple(sorted(set(consultancies)))


def scan_candidate_inspection_pdf(
    candidate: DigestCandidate,
    pdf_cache_dir: Path,
    run_date: date,
    downloader: Callable[..., Path] | None = None,
    inspector: Callable[[Path], PdfMetrics] | None = None,
    text_extractor: Callable[[Path], str] | None = None,
) -> BeSignalResult:
    """Download and regex-scan the newest eligible native DREAL inspection PDF (0 EUR OCR).

    Selects at most one inspection dated within ``[act_date - 365d, run_date]``.
    Scanned PDFs and corrupted-CMap PDFs are skipped immediately without invoking
    any LLM or OCR engine.

    Args:
        candidate: Enforcement candidate carrying ``recent_inspections``.
        pdf_cache_dir: Gitignored local cache directory for downloaded PDFs.
        run_date: Digest execution date.
        downloader: Optional injectable PDF downloader (defaults to ``download_pdf``).
        inspector: Optional injectable PDF inspector (defaults to ``inspect_pdf``).
        text_extractor: Optional injectable native text extractor.

    Returns:
        ``BeSignalResult`` summarizing match status and sanitized excerpt.
    """
    act_dt = _parse_iso_date(candidate.act_date)
    if act_dt is None or not candidate.recent_inspections:
        return _empty_be_signal("NO_INSPECTION_URL")

    min_insp_date = (act_dt - timedelta(days=365)).isoformat()
    max_insp_date = run_date.isoformat()
    eligible = [
        (d, u) for d, u in candidate.recent_inspections if min_insp_date <= d <= max_insp_date
    ]
    if not eligible:
        return _empty_be_signal("NO_INSPECTION_URL")

    insp_date, insp_url = sorted(eligible, key=lambda pair: pair[0], reverse=True)[0]
    dl_fn = downloader or download_pdf
    insp_fn = inspector or inspect_pdf
    txt_fn = text_extractor or _extract_native_pdf_text

    stem = f"insp_{hashlib.sha256(insp_url.encode('utf-8')).hexdigest()[:16]}"
    try:
        pdf_path = dl_fn(insp_url, pdf_cache_dir, stem, overwrite=False)
        metrics = insp_fn(pdf_path)
    except (UpstreamApiError, PdfInspectionError, OSError):
        return BeSignalResult(
            flag_be_command_required=False,
            matched_signals=(),
            source_inspection_date=insp_date,
            source_inspection_url=insp_url,
            sanitized_excerpt=None,
            private_named_consultancies=(),
            pdf_status="ERROR",
        )

    if metrics.is_scanned:
        return BeSignalResult(
            flag_be_command_required=False,
            matched_signals=(),
            source_inspection_date=insp_date,
            source_inspection_url=insp_url,
            sanitized_excerpt=None,
            private_named_consultancies=(),
            pdf_status="SCANNED_SKIPPED",
        )

    try:
        native_text = txt_fn(pdf_path)
    except (GeminiExtractionError, PdfInspectionError, OSError):
        return BeSignalResult(
            flag_be_command_required=False,
            matched_signals=(),
            source_inspection_date=insp_date,
            source_inspection_url=insp_url,
            sanitized_excerpt=None,
            private_named_consultancies=(),
            pdf_status="ERROR",
        )

    if not is_readable_native_text(native_text):
        return BeSignalResult(
            flag_be_command_required=False,
            matched_signals=(),
            source_inspection_date=insp_date,
            source_inspection_url=insp_url,
            sanitized_excerpt=None,
            private_named_consultancies=(),
            pdf_status="CORRUPTED_CMAP_SKIPPED",
        )

    hit, signals, excerpt, consultancies = detect_be_command_signal(native_text)
    return BeSignalResult(
        flag_be_command_required=hit,
        matched_signals=signals,
        source_inspection_date=insp_date,
        source_inspection_url=insp_url,
        sanitized_excerpt=excerpt,
        private_named_consultancies=consultancies,
        pdf_status="NATIVE_HIT" if hit else "NATIVE_NO_HIT",
    )


def _extract_corporate_parent(dirigeants: Any) -> str | None:
    """Extract the first corporate executive parent name, ignoring personal names and auditors."""
    if not isinstance(dirigeants, list):
        return None
    for entry in dirigeants:
        if not isinstance(entry, dict):
            continue
        if _normalize_ascii(str(entry.get("type_dirigeant") or "")) != "personne morale":
            continue
        qualite = _normalize_ascii(str(entry.get("qualite") or ""))
        if any(excl in qualite for excl in _PARENT_EXCLUDED_ROLES):
            continue
        if not any(role in qualite for role in _PARENT_EXEC_ROLES):
            continue
        denom = str(entry.get("denomination") or "").strip()
        if denom:
            return strip_pii(denom)
    return None


def enrich_corporate_siren(
    siren: str | None,
    fetch_json: Callable[[str], dict[str, Any]] | None = None,
) -> DinumCorporateProfile | None:
    """Enrich a 9-digit French SIREN via DINUM ``recherche-entreprises.api.gouv.fr``.

    Extracts legal form (``nature_juridique``) to enforce EI (``1000``) and public
    entity (``7xxx``) exclusions, company size, open establishment count, and
    corporate parent holding without retaining any personal executive PII.

    Args:
        siren: 9-digit SIREN string or None.
        fetch_json: Optional injectable HTTPS JSON fetcher.

    Returns:
        ``DinumCorporateProfile`` or None when unavailable or on transient error.
    """
    if not siren or not _SIREN_RE.match(siren):
        return None
    fetcher = fetch_json or _http_get_json
    params = urllib.parse.urlencode({"q": siren, "per_page": 1})
    try:
        payload = fetcher(f"{RECHERCHE_ENTREPRISES_URL}?{params}")
    except UpstreamApiError:
        return None

    results = payload.get("results") or []
    if not isinstance(results, list) or not results or not isinstance(results[0], dict):
        return None
    top = results[0]

    nature_raw = str(top.get("nature_juridique") or "").strip() or None
    cat_raw = str(top.get("categorie_entreprise") or "").strip() or None
    est_count_raw = top.get("nombre_etablissements_ouverts")
    est_count = (
        est_count_raw
        if isinstance(est_count_raw, int) and not isinstance(est_count_raw, bool)
        else None
    )
    nom_raw = str(top.get("nom_complet") or "").strip() or None
    is_ei = nature_raw == "1000"
    is_public = bool(nature_raw and nature_raw.startswith("7")) or siren.startswith(("1", "2"))

    return DinumCorporateProfile(
        siren=str(top.get("siren") or siren),
        nom_complet=None if is_ei else (strip_pii(nom_raw) if nom_raw else None),
        nature_juridique=nature_raw,
        categorie_entreprise=cat_raw,
        nombre_etablissements_ouverts=est_count,
        activite_principale=str(top.get("activite_principale") or "").strip() or None,
        etat_administratif=str(top.get("etat_administratif") or "").strip() or None,
        parent_company_name=_extract_corporate_parent(top.get("dirigeants")),
        is_individual_enterprise=is_ei,
        is_public_entity=is_public,
    )


def _is_multi_site_corporate(corporate: DinumCorporateProfile | None) -> bool:
    """Return True when DINUM indicates a multi-site GE/ETI corporate group."""
    if corporate is None:
        return False
    if corporate.categorie_entreprise in ("GE", "ETI"):
        return True
    return (corporate.nombre_etablissements_ouverts or 0) >= 5


def score_candidate(
    candidate: DigestCandidate,
    siren_site_count: int,
    corporate: DinumCorporateProfile | None,
    filename_ssp: bool,
    be_signal: BeSignalResult,
    *,
    operator_mismatch: bool = False,
) -> tuple[int, tuple[str, ...], OutboundAngle]:
    """Compute deterministic priority score, reason tags, and primary outbound angle.

    When ``operator_mismatch`` is True, DINUM corporate attributes and SIREN
    multi-site counts are withheld so closed legacy SIRET owners never trigger
    false Angle A HQ routing.

    Args:
        candidate: Enforcement candidate.
        siren_site_count: Distinct enforcement sites observed for the SIREN.
        corporate: Optional DINUM corporate enrichment profile.
        filename_ssp: Whether the act filename carries SSP/PFAS/cessation cues.
        be_signal: Zero-OCR inspection PDF signal result.
        operator_mismatch: Whether DINUM points to a closed/mismatched legacy owner.

    Returns:
        Tuple of ``(score, reason_tags, primary_angle)``.
    """
    score = 0
    reasons: list[str] = []
    rubs = set(candidate.rubriques)

    effective_corporate = None if operator_mismatch else corporate
    effective_siren_count = 1 if operator_mismatch else siren_site_count

    if candidate.enforcement_kind in ("URGENCE", "SANCTION"):
        score += 40
        reasons.append(f"ACT_{candidate.enforcement_kind}")
    elif candidate.enforcement_kind == "CONSERVATOIRE":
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

    if candidate.is_seveso:
        score += 30
        reasons.append("SEVESO")
    if be_signal.flag_be_command_required:
        score += 25
        reasons.append("BE_COMMAND_REQUIRED")
    if rubs & LOGISTICS_RUBRIQUES:
        score += 25
        reasons.append("LOGISTICS_1510")
    if candidate.is_ied:
        score += 20
        reasons.append("IED")
    if filename_ssp:
        score += 20
        reasons.append("SSP_FILENAME_SIGNAL")
    if candidate.priorite_nationale:
        score += 10
        reasons.append("PRIORITE_NATIONALE")
    if any(code.startswith(CHEM_HAZMAT_PREFIXES) for code in rubs):
        score += 10
        reasons.append("CHEM_HAZMAT")
    if candidate.regime == "AUTORISATION":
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
    elif be_signal.flag_be_command_required or filename_ssp:
        angle = "ANGLE_C_SSP_DEMAND"
    elif rubs & LOGISTICS_RUBRIQUES:
        angle = "ANGLE_B_REIT_INSURANCE_1510"
    elif (
        candidate.is_seveso
        or candidate.is_ied
        or candidate.enforcement_kind in ("URGENCE", "SANCTION")
    ):
        angle = "ANGLE_B_INSURANCE_LAW_IED"
    else:
        angle = "WATCHLIST_OTHER"

    return score, tuple(reasons), angle


def _item_sort_key(item: DigestItem) -> tuple[int, int, str]:
    """Deterministic descending-score, newest-date-first, ascending-site_id sort key."""
    return (
        -item.score,
        -(_parse_iso_date(item.candidate.act_date) or date.min).toordinal(),
        item.candidate.site_id,
    )


def select_diverse_top_k(
    scored: Sequence[DigestItem],
    max_items: int,
    per_angle_cap: int,
) -> list[DigestItem]:
    """Select up to ``max_items`` signals with a first-pass per-angle diversity cap.

    Pass 1 caps each outbound angle at ``per_angle_cap`` so high-volume industrial
    angles never crowd out multi-site or SSP demand signals. Pass 2 backfills any
    remaining slots strictly by descending score.

    Args:
        scored: Pre-filtered ``DigestItem`` records meeting ``min_score``.
        max_items: Hard maximum number of items returned.
        per_angle_cap: First-pass cap per ``OutboundAngle``.

    Returns:
        Ranked list of ``DigestItem`` instances with 1-based ``rank`` assigned.
    """
    ordered = sorted(scored, key=_item_sort_key)

    chosen: list[DigestItem] = []
    deferred: list[DigestItem] = []
    angle_counts: Counter[str] = Counter()

    for item in ordered:
        if len(chosen) >= max_items:
            break
        if angle_counts[item.angle] < per_angle_cap:
            chosen.append(item)
            angle_counts[item.angle] += 1
        else:
            deferred.append(item)

    for item in deferred:
        if len(chosen) >= max_items:
            break
        chosen.append(item)

    chosen.sort(key=_item_sort_key)
    return [
        DigestItem(
            rank=idx,
            score=item.score,
            angle=item.angle,
            reasons=item.reasons,
            candidate=item.candidate,
            siren_distinct_sites_in_history=item.siren_distinct_sites_in_history,
            corporate=item.corporate,
            be_signal=item.be_signal,
            filename_ssp_signal=item.filename_ssp_signal,
            extra_act_urls=item.extra_act_urls,
            catalog_site_name=item.catalog_site_name,
            dinum_legal_name=item.dinum_legal_name,
            operator_mismatch=item.operator_mismatch,
        )
        for idx, item in enumerate(chosen, start=1)
    ]


def _load_json_dict(path: Path) -> dict[str, Any]:
    """Read a JSON object from disk, returning an empty dict when absent."""
    if not path.is_file():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    return payload if isinstance(payload, dict) else {}


def _write_json_atomic(path: Path, payload: Any) -> None:
    """Atomically write indented UTF-8 JSON to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _dinum_from_cache_entry(raw: dict[str, Any]) -> DinumCorporateProfile:
    """Hydrate a ``DinumCorporateProfile`` from the local 30-day DINUM cache."""
    return DinumCorporateProfile(
        siren=str(raw["siren"]),
        nom_complet=raw.get("nom_complet"),
        nature_juridique=raw.get("nature_juridique"),
        categorie_entreprise=raw.get("categorie_entreprise"),
        nombre_etablissements_ouverts=raw.get("nombre_etablissements_ouverts"),
        activite_principale=raw.get("activite_principale"),
        etat_administratif=raw.get("etat_administratif"),
        parent_company_name=raw.get("parent_company_name"),
        is_individual_enterprise=bool(raw.get("is_individual_enterprise", False)),
        is_public_entity=bool(raw.get("is_public_entity", False)),
    )


def _filter_and_shortlist(
    candidates: Sequence[DigestCandidate],
    siren_history: dict[str, set[str]],
    emitted_urls: set[str],
    win_start_iso: str,
    run_iso: str,
    shortlist_cap: int,
    excluded: Counter[str],
) -> tuple[list[tuple[int, DigestCandidate, int, bool, tuple[str, ...]]], int]:
    """Filter window-eligible acts, collapse to 1 slot per ``site_id``, and shortlist."""
    acts_by_site: dict[str, list[DigestCandidate]] = defaultdict(list)
    for cand in candidates:
        if cand.enforcement_kind not in DIGEST_ELIGIBLE_KINDS:
            excluded["NON_ELIGIBLE_KIND"] += 1
            continue
        if cand.act_date < win_start_iso or cand.act_date > run_iso:
            excluded["OUTSIDE_WINDOW"] += 1
            continue
        if cand.site_has_later_lifting:
            excluded["LIFTED"] += 1
            continue
        if cand.url in emitted_urls:
            excluded["ALREADY_EMITTED"] += 1
            continue
        acts_by_site[cand.site_id].append(cand)

    window_fresh_rows = len(acts_by_site)
    prelim: list[tuple[int, DigestCandidate, int, bool, tuple[str, ...]]] = []

    for site_id in sorted(acts_by_site):
        site_acts = acts_by_site[site_id]
        siren_count = len(siren_history.get(site_acts[0].siren or "", set()))
        merged_fn_ssp = any(detect_filename_ssp_signal(act.nom_fichier) for act in site_acts)

        def _within_site_rank(
            act: DigestCandidate,
            *,
            _siren_count: int = siren_count,
            _merged_ssp: bool = merged_fn_ssp,
        ) -> tuple[int, int, int, str]:
            p_score, _, _ = score_candidate(
                act, _siren_count, None, _merged_ssp, _empty_be_signal("NOT_CHECKED")
            )
            return (
                -p_score,
                -_ENFORCEMENT_PRIORITY.get(act.enforcement_kind, 0),
                -(_parse_iso_date(act.act_date) or date.min).toordinal(),
                act.url,
            )

        ordered_acts = sorted(site_acts, key=_within_site_rank)
        winner = ordered_acts[0]
        extra_act_urls = tuple(
            sorted({act.url for act in ordered_acts[1:] if act.url != winner.url})
        )
        if extra_act_urls:
            excluded["COLLAPSED_SAME_SITE_ACT"] += len(extra_act_urls)

        winner_siren_count = len(siren_history.get(winner.siren or "", set()))
        noise_reason = is_low_wtp_noise(winner, winner_siren_count)
        if noise_reason is not None:
            excluded[noise_reason] += 1
            continue

        prelim_score, _, _ = score_candidate(
            winner, winner_siren_count, None, merged_fn_ssp, _empty_be_signal("NOT_CHECKED")
        )
        prelim.append((prelim_score, winner, winner_siren_count, merged_fn_ssp, extra_act_urls))

    prelim.sort(
        key=lambda row: (
            -row[0],
            -(_parse_iso_date(row[1].act_date) or date.min).toordinal(),
            row[1].site_id,
        )
    )
    shortlist: list[tuple[int, DigestCandidate, int, bool, tuple[str, ...]]] = []
    seen_sites: set[str] = set()
    for row in prelim:
        _, cand, _, fn_ssp, _ = row
        must_keep = cand.enforcement_kind in ("URGENCE", "SANCTION") or fn_ssp
        if (len(shortlist) < shortlist_cap or must_keep) and cand.site_id not in seen_sites:
            shortlist.append(row)
            seen_sites.add(cand.site_id)
    return shortlist, window_fresh_rows


def _resolve_corporate_profile(
    siren: str | None,
    run_date: date,
    dinum_cache: dict[str, Any],
    dinum_interval_s: float,
    last_dinum_ts: float,
    dinum_enricher: Callable[[str], DinumCorporateProfile | None] | None,
) -> tuple[DinumCorporateProfile | None, float, bool]:
    """Lookup a SIREN profile via the 30-day local cache or polite DINUM API call."""
    if not siren or not _SIREN_RE.match(siren):
        return None, last_dinum_ts, False

    cached_entry = dinum_cache.get(siren)
    cached_dt = (
        _parse_iso_date(str(cached_entry.get("cached_at") or ""))
        if isinstance(cached_entry, dict)
        else None
    )
    if (
        isinstance(cached_entry, dict)
        and cached_dt is not None
        and (run_date - cached_dt).days <= DINUM_CACHE_TTL_DAYS
    ):
        return _dinum_from_cache_entry(cached_entry["profile"]), last_dinum_ts, False

    if dinum_enricher is None and dinum_interval_s > 0 and last_dinum_ts > 0:
        wait = dinum_interval_s - (time.monotonic() - last_dinum_ts)
        if wait > 0:
            time.sleep(wait)

    corporate = (
        dinum_enricher(siren) if dinum_enricher is not None else enrich_corporate_siren(siren)
    )
    now_ts = time.monotonic()
    if corporate is None:
        return None, now_ts, False

    dinum_cache[siren] = {"cached_at": run_date.isoformat(), "profile": asdict(corporate)}
    return corporate, now_ts, True


def build_weekly_digest(
    candidates: Sequence[DigestCandidate],
    state_path: Path,
    pdf_cache_dir: Path,
    config: DigestConfig,
    dinum_enricher: Callable[[str], DinumCorporateProfile | None] | None = None,
    pdf_scanner: Callable[[DigestCandidate, Path, date], BeSignalResult] | None = None,
    dinum_cache_path: Path | None = None,
) -> WeeklyFounderDigest:
    """Filter, enrich, score, and persist state for one weekly founder digest run.

    Args:
        candidates: Deduplicated candidates across the available rolling history.
        state_path: Path to ``digest_state.json`` tracking previously emitted URLs.
        pdf_cache_dir: Local gitignored directory for inspection PDF caching.
        config: ``DigestConfig`` controlling window, thresholds, and enrichment caps.
        dinum_enricher: Optional injectable SIREN enricher for unit tests.
        pdf_scanner: Optional injectable inspection PDF scanner for unit tests.
        dinum_cache_path: Optional path to persistent 30-day DINUM cache file.

    Returns:
        Populated ``WeeklyFounderDigest`` dataclass.
    """
    window_start = config.run_date - timedelta(days=config.window_days)
    win_start_iso = window_start.isoformat()
    run_iso = config.run_date.isoformat()

    state = _load_json_dict(state_path)
    emitted_urls: set[str] = set(state.get("emitted_urls") or [])
    excluded: Counter[str] = Counter()

    if config.seed_state_only:
        seeded = {c.url for c in candidates if c.act_date <= run_iso}
        state["emitted_urls"] = sorted(emitted_urls | seeded)
        state["last_run_date"] = run_iso
        _write_json_atomic(state_path, state)
        return WeeklyFounderDigest(
            run_date=run_iso,
            window_start=win_start_iso,
            window_days=config.window_days,
            input_total_rows=len(candidates),
            window_fresh_rows=0,
            excluded_counts={"SEEDED_ONLY": len(seeded)},
            selected_items=(),
            angle_counts={},
        )

    siren_history = build_siren_site_history(candidates, as_of_date=config.run_date)
    shortlist, window_fresh_rows = _filter_and_shortlist(
        candidates=candidates,
        siren_history=siren_history,
        emitted_urls=emitted_urls,
        win_start_iso=win_start_iso,
        run_iso=run_iso,
        shortlist_cap=config.shortlist_enrichment_cap,
        excluded=excluded,
    )

    cache_file = dinum_cache_path or (state_path.parent / "dinum_cache.json")
    dinum_cache = _load_json_dict(cache_file) if config.enable_dinum_enrichment else {}
    dinum_dirty = False
    last_dinum_ts = 0.0
    last_pdf_ts = 0.0

    scored_items: list[DigestItem] = []
    for _, cand, siren_count, fn_ssp, extra_act_urls in shortlist:
        corporate: DinumCorporateProfile | None = None
        if config.enable_dinum_enrichment:
            corporate, last_dinum_ts, updated = _resolve_corporate_profile(
                siren=cand.siren,
                run_date=config.run_date,
                dinum_cache=dinum_cache,
                dinum_interval_s=config.dinum_interval_s,
                last_dinum_ts=last_dinum_ts,
                dinum_enricher=dinum_enricher,
            )
            dinum_dirty = dinum_dirty or updated

        catalog_site_name = cand.establishment_name or f"Site AIOT {cand.site_id}"
        dinum_legal_name = corporate.nom_complet if corporate is not None else None
        operator_mismatch = False

        # Corporate eligibility guards (EI 1000, Public 7xxx, Closed entities + mismatch guard).
        if corporate is not None:
            if corporate.is_individual_enterprise:
                excluded["EXCLUDED_EI_1000"] += 1
                continue
            if corporate.is_public_entity:
                excluded["EXCLUDED_PUBLIC_ENTITY_7XXX"] += 1
                continue
            operator_mismatch = detect_operator_mismatch(
                catalog_site_name,
                dinum_legal_name,
                corporate.nombre_etablissements_ouverts,
                etat_administratif=corporate.etat_administratif,
            )
            same_entity = has_operator_name_overlap(catalog_site_name, dinum_legal_name)
            # Exclude a genuinely closed entity when Georisques and DINUM agree on the
            # operator and no SSP signal is present; preserve mismatched legacy SIRETs
            # (e.g. 0007201587 CARTOL INDUSTRIE -> HEULIEZ SAS) with operator_mismatch=True.
            if corporate.etat_administratif == "C" and same_entity and not fn_ssp:
                excluded["EXCLUDED_CLOSED_ENTITY"] += 1
                continue
        elif cand.siren and cand.siren.startswith(("1", "2")):
            excluded["EXCLUDED_PUBLIC_SIREN_FALLBACK"] += 1
            continue

        be_signal = _empty_be_signal("NOT_CHECKED")
        if config.enable_be_pdf_scan and cand.recent_inspections:
            if pdf_scanner is None and config.pdf_interval_s > 0 and last_pdf_ts > 0:
                wait = config.pdf_interval_s - (time.monotonic() - last_pdf_ts)
                if wait > 0:
                    time.sleep(wait)
            be_signal = (
                pdf_scanner(cand, pdf_cache_dir, config.run_date)
                if pdf_scanner is not None
                else scan_candidate_inspection_pdf(cand, pdf_cache_dir, config.run_date)
            )
            last_pdf_ts = time.monotonic()

        final_score, reasons, angle = score_candidate(
            cand,
            siren_count,
            corporate,
            fn_ssp,
            be_signal,
            operator_mismatch=operator_mismatch,
        )
        if final_score < config.min_score:
            excluded["BELOW_MIN_SCORE"] += 1
            continue

        scored_items.append(
            DigestItem(
                rank=0,
                score=final_score,
                angle=angle,
                reasons=reasons,
                candidate=cand,
                siren_distinct_sites_in_history=siren_count,
                corporate=corporate,
                be_signal=be_signal,
                filename_ssp_signal=fn_ssp,
                extra_act_urls=extra_act_urls,
                catalog_site_name=catalog_site_name,
                dinum_legal_name=dinum_legal_name,
                operator_mismatch=operator_mismatch,
            )
        )

    if dinum_dirty:
        _write_json_atomic(cache_file, dinum_cache)

    selected = select_diverse_top_k(
        scored_items, max_items=config.max_items, per_angle_cap=config.per_angle_cap
    )

    # Record surfaced primary and collapsed same-site URLs so secondary PDFs never resurface.
    newly_seen = {item.candidate.url for item in selected} | {
        extra_url for item in selected for extra_url in item.extra_act_urls
    }
    state["emitted_urls"] = sorted(emitted_urls | newly_seen)
    state["last_run_date"] = run_iso
    _write_json_atomic(state_path, state)

    angle_counts = Counter(item.angle for item in selected)
    return WeeklyFounderDigest(
        run_date=run_iso,
        window_start=win_start_iso,
        window_days=config.window_days,
        input_total_rows=len(candidates),
        window_fresh_rows=window_fresh_rows,
        excluded_counts=dict(sorted(excluded.items())),
        selected_items=tuple(selected),
        angle_counts=dict(sorted(angle_counts.items())),
    )


def render_markdown_digest(digest: WeeklyFounderDigest) -> str:
    """Render the private founder weekly triage brief in Markdown (zero em-dashes).

    Args:
        digest: Completed ``WeeklyFounderDigest`` payload.

    Returns:
        UTF-8 Markdown brief ready for founder review.
    """
    lines: list[str] = [
        f"# VigilSite : Digest Evenementiel Fondateur ({digest.run_date})",
        "",
        f"- **Fenetre analysee :** `{digest.window_start}` -> `{digest.run_date}` "
        f"(`{digest.window_days}` jours, actes non leves uniquement)",
        f"- **Entrees lues / Fraiches dans la fenetre / Retenues :** "
        f"`{digest.input_total_rows}` / `{digest.window_fresh_rows}` / "
        f"`{len(digest.selected_items)}`",
        f"- **Exclusions appliquees :** `{json.dumps(digest.excluded_counts, ensure_ascii=False)}`",
        "",
        "> **Rappels obligatoires avant envoi (usage interne strict, jamais d'envoi auto) :**",
        "> 1. Citer le mois et l'annee explicites de `act_date` (ne jamais ecrire « hier »).",
        "> 2. Email Touch #1 en texte brut uniquement, sans lien et sans HTML (Google Workspace).",
        "> 3. Zero tiret cadratin ; ancrer `ICPE` et `Georisques` des la 1re phrase.",
        "> 4. Angle B : exemple public recent sauf lien client/proprietaire verifie.",
        "> 5. Ne jamais publier ni imputer de responsabilite aux BE mentionnes en interne.",
        "",
    ]

    if not digest.selected_items:
        lines.append("_Aucun nouveau signal depassant le seuil cette semaine._")
        return "\n".join(lines) + "\n"

    grouped: dict[OutboundAngle, list[DigestItem]] = defaultdict(list)
    for item in digest.selected_items:
        grouped[item.angle].append(item)

    angle_order: tuple[OutboundAngle, ...] = (
        "ANGLE_A_MULTI_SITE_HQ",
        "ANGLE_C_SSP_DEMAND",
        "ANGLE_B_REIT_INSURANCE_1510",
        "ANGLE_B_INSURANCE_LAW_IED",
        "WATCHLIST_OTHER",
    )

    for angle in angle_order:
        bucket = grouped.get(angle)
        if not bucket:
            continue
        lines.append(f"## {_ANGLE_LABELS_FR[angle]} ({len(bucket)})")
        lines.append(f"_{_ANGLE_CUES_FR[angle]}_")
        lines.append("")
        for item in bucket:
            cand = item.candidate
            corp = item.corporate
            catalog_name = (
                item.catalog_site_name or cand.establishment_name or f"Site AIOT {cand.site_id}"
            )
            dinum_name = (
                item.dinum_legal_name
                if item.dinum_legal_name is not None
                else (corp.nom_complet if corp and corp.nom_complet else None)
            )
            mismatch = item.operator_mismatch or (
                corp is not None
                and detect_operator_mismatch(
                    catalog_name,
                    dinum_name,
                    corp.nombre_etablissements_ouverts,
                    etat_administratif=corp.etat_administratif,
                )
            )

            corp_meta_parts: list[str] = []
            if not mismatch and corp is not None:
                if corp.categorie_entreprise:
                    corp_meta_parts.append(corp.categorie_entreprise)
                if corp.nombre_etablissements_ouverts is not None:
                    corp_meta_parts.append(f"{corp.nombre_etablissements_ouverts} etab. ouverts")
                if corp.parent_company_name:
                    corp_meta_parts.append(f"Maison-mere : {corp.parent_company_name}")
            corp_suffix = f" ({', '.join(corp_meta_parts)})" if corp_meta_parts else ""

            loc = f"dpt {cand.department_code}" + (
                f", {cand.municipality}" if cand.municipality else ""
            )
            rubs_str = ", ".join(cand.rubriques[:8]) or "n/a"

            lines.append(f"### #{item.rank} [Score {item.score}] {catalog_name}{corp_suffix}")
            if mismatch:
                dinum_display = dinum_name or "n/a"
                open_label = (
                    str(corp.nombre_etablissements_ouverts)
                    if corp is not None and corp.nombre_etablissements_ouverts is not None
                    else "n/a"
                )
                lines.append(
                    "- **[ATTENTION : ECART EXPLOITANT / SIRET HISTORIQUE]** "
                    f"Exploitant Georisques : `{catalog_name}` | "
                    f"Entite DINUM : `{dinum_display}` (etab. ouverts : `{open_label}`)"
                )
            elif dinum_name and dinum_name != catalog_name:
                lines.append(
                    f"- **Exploitant Georisques :** `{catalog_name}` | "
                    f"**Entite legale DINUM :** `{dinum_name}`"
                )
            lines.append(
                f"- **Acte :** `{cand.enforcement_kind}` date du **`{cand.act_date}`** | "
                f"**Site :** `{cand.site_id}` ({loc}) | **Regime :** `{cand.regime}`"
            )
            siret_label = cand.siret or "n/a"
            siren_label = cand.siren or "n/a"
            lines.append(
                f"- **Identifiants :** SIRET `{siret_label}` | SIREN `{siren_label}` "
                f"(sites en arrete sur l'historique : `{item.siren_distinct_sites_in_history}`)"
            )
            lines.append(
                f"- **Signaux :** `{', '.join(item.reasons)}` | **Rubriques :** `{rubs_str}`"
            )
            lines.append(f"- **PDF officiel Georisques :** {cand.url}")
            if item.extra_act_urls:
                lines.append(
                    "- **Actes PDF complementaires (meme site) :** "
                    + ", ".join(item.extra_act_urls)
                )
            if item.be_signal.flag_be_command_required:
                matched_str = ", ".join(item.be_signal.matched_signals)
                lines.append(
                    f"- **Signal BE_COMMAND_REQUIRED (`{matched_str}`) :** "
                    f"inspection du `{item.be_signal.source_inspection_date}` -> "
                    f"`{item.be_signal.sanitized_excerpt}`"
                )
            if item.be_signal.private_named_consultancies:
                lines.append(
                    "- **[INTERNE - NE PAS PUBLIER NI IMPUTER] BE cites dans l'inspection :** "
                    f"`{', '.join(item.be_signal.private_named_consultancies)}`"
                )
            lines.append("")

    # Guarantee zero em-dashes in founder copy.
    return ("\n".join(lines) + "\n").replace("\u2014", "-")


def _assert_zero_pii(digest: WeeklyFounderDigest, rendered_text: str, label: str) -> None:
    """Fail closed on email addresses or phone numbers without tripping on 10-digit codeAIOT IDs."""
    if "@" in rendered_text or _FORMATTED_FRENCH_PHONE_RE.search(rendered_text):
        raise DigestError(f"PII leak detected in {label}.")
    for item in digest.selected_items:
        free_fields = (
            item.catalog_site_name,
            item.dinum_legal_name,
            item.candidate.establishment_name,
            item.candidate.municipality,
            item.candidate.nom_fichier,
            item.corporate.nom_complet if item.corporate else None,
            item.corporate.parent_company_name if item.corporate else None,
            item.be_signal.sanitized_excerpt,
        )
        for field in free_fields:
            if not field:
                continue
            email_hits, phone_hits = count_pii_hits(field)
            if email_hits > 0 or phone_hits > 0:
                raise DigestError(
                    f"PII leak detected in {label} free-text field "
                    f"(emails={email_hits}, phones={phone_hits})."
                )


def write_digest_outputs(
    digest: WeeklyFounderDigest,
    out_dir: Path,
) -> tuple[Path, Path]:
    """Validate Zero-PII invariants and atomically write Markdown and JSON digests.

    Args:
        digest: Completed ``WeeklyFounderDigest``.
        out_dir: Gitignored destination directory (e.g. ``data/founder_digest``).

    Returns:
        Tuple of ``(markdown_path, json_path)``.

    Raises:
        DigestError: If ``run_date`` is unsafe, output path escapes ``out_dir``,
            or incidental PII is detected in either output.
    """
    if not _ISO_DATE_RE.match(digest.run_date):
        raise DigestError(f"Unsafe run_date for output filename: {digest.run_date!r}")

    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        md_path = safe_resolve_under(out_dir, f"digest_{digest.run_date}.md")
        json_path = safe_resolve_under(out_dir, f"digest_{digest.run_date}.json")
    except PdfInspectionError as exc:
        raise DigestError(str(exc)) from exc

    md_text = render_markdown_digest(digest)
    json_text = json.dumps(digest.to_dict(), ensure_ascii=False, indent=2) + "\n"

    _assert_zero_pii(digest, md_text, md_path.name)
    _assert_zero_pii(digest, json_text, json_path.name)

    md_tmp = md_path.with_suffix(".md.tmp")
    md_tmp.write_text(md_text, encoding="utf-8")
    md_tmp.replace(md_path)

    json_tmp = json_path.with_suffix(".json.tmp")
    json_tmp.write_text(json_text, encoding="utf-8")
    json_tmp.replace(json_path)

    return md_path, json_path


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for ``founder_event_digest.py``."""
    parser = argparse.ArgumentParser(
        description="Build the private weekly VigilSite founder event-driven outbound digest."
    )
    parser.add_argument(
        "--input",
        nargs="+",
        type=Path,
        required=True,
        help="One or more catalog.sqlite[.gz], digest_candidates.jsonl, or manifest.jsonl files.",
    )
    parser.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--pdf-cache-dir", type=Path, default=DEFAULT_PDF_CACHE_DIR)
    parser.add_argument(
        "--run-date",
        default=datetime.now(tz=UTC).strftime("%Y-%m-%d"),
        help="Reference date YYYY-MM-DD (default today UTC).",
    )
    parser.add_argument("--window-days", type=int, default=21)
    parser.add_argument("--min-score", type=int, default=35)
    parser.add_argument("--max-items", type=int, default=15)
    parser.add_argument("--per-angle-cap", type=int, default=6)
    parser.add_argument("--shortlist-cap", type=int, default=25)
    parser.add_argument("--no-dinum", action="store_true", help="Disable live DINUM lookups.")
    parser.add_argument(
        "--no-be-pdf-scan",
        action="store_true",
        help="Disable native inspection PDF BE_COMMAND_REQUIRED scans.",
    )
    parser.add_argument(
        "--seed-state-only",
        action="store_true",
        help="Bootstrap state file with historical URLs without emitting backlog items.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``founder_event_digest.py``."""
    args = build_arg_parser().parse_args(argv)
    run_dt = _parse_iso_date(args.run_date)
    if run_dt is None:
        raise DigestError(f"Invalid --run-date (expected YYYY-MM-DD): {args.run_date!r}")

    candidates = load_candidates(args.input)
    config = DigestConfig(
        run_date=run_dt,
        window_days=args.window_days,
        min_score=args.min_score,
        max_items=args.max_items,
        shortlist_enrichment_cap=args.shortlist_cap,
        per_angle_cap=args.per_angle_cap,
        enable_dinum_enrichment=not args.no_dinum,
        enable_be_pdf_scan=not args.no_be_pdf_scan,
        seed_state_only=args.seed_state_only,
    )
    digest = build_weekly_digest(
        candidates=candidates,
        state_path=args.state_file,
        pdf_cache_dir=args.pdf_cache_dir,
        config=config,
    )
    md_path, json_path = write_digest_outputs(digest, args.out_dir)
    print(
        json.dumps(
            {
                "run_date": digest.run_date,
                "selected_count": len(digest.selected_items),
                "angle_counts": digest.angle_counts,
                "markdown_path": str(md_path),
                "json_path": str(json_path),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
