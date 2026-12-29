"""Atomic compiler from Géorisques JSON/JSONL records into SQLite FTS5.

Transforms ``sample/sandbox/data/sample_250.json`` (or production daily
JSONL exports) into a read-only-ready ``catalog.sqlite`` (and optional
``catalog.sqlite.gz``) containing normalized ICPE establishment dossiers,
FTS5 full-text indexes, and deterministic French factual summaries.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sqlite3
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Final, cast

from vigilsite.domain.models import (
    GEORISQUES_PDF_URL_PREFIX,
    PDF_DOC_ID_PATTERN,
    PDF_GCS_OBJECT_PATTERN,
    SIREN_PATTERN,
    SIRET_PATTERN,
    SITE_ID_PATTERN,
    CatalogMeta,
    EnforcementStatusCode,
    NonConformity,
    RubriqueDetail,
    SiteDossier,
    SiteStats,
    TimelineEvent,
    compute_pdf_doc_id,
)
from vigilsite.exceptions import CatalogUnavailableError

CATALOG_SCHEMA_VERSION: Final[str] = "1"
DEFAULT_SOURCE_ATTRIBUTION: Final[str] = (
    "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0)"
)
VALID_STATUS_CODES: Final[frozenset[str]] = frozenset(
    {"OVERDUE", "OPEN", "LIFTED", "SANCTIONED", "NONE"}
)
DEFAULT_STATUS_LABELS_FR: Final[dict[EnforcementStatusCode, str]] = {
    "OVERDUE": "Échéance dépassée (sans levée publiée)",
    "OPEN": "En cours (sans levée publiée)",
    "LIFTED": "Levée publiée",
    "SANCTIONED": "Sanction publiée",
    "NONE": "Aucune APMD publiée",
}
CATEGORY_LABELS_FR: Final[dict[str, str]] = {
    "FIRE_SAFETY_SPRINKLER": "sécurité incendie et moyens d'extinction",
    "RETENTION_CONTAINMENT": "rétention et confinement des eaux",
    "WATER_DISCHARGE_VLE": "rejets aqueux et surveillance des eaux",
    "AIR_EMISSIONS_VLE": "émissions atmosphériques",
    "WASTE_MANAGEMENT": "gestion des déchets",
    "UNLABELED_OR_ILLEGAL_STORAGE": "tenue de l'état des stocks et entreposage",
    "ADMINISTRATIVE_DECLARATION": "obligations déclaratives et suivi réglementaire",
    "NOISE_NUISANCE": "bruit et nuisances sonores",
    "NOISE_VIBRATION": "bruit et vibrations",
    "PFAS_HAZARDOUS_SUBSTANCES": "substances dangereuses et PFAS",
    "ATEX_ELECTRICAL": "installations électriques et zonage ATEX",
    "SOIL_GROUNDWATER": "sols et eaux souterraines",
    "OTHER": "prescriptions techniques ICPE",
}
REGIME_LABELS_FR: Final[dict[str, str]] = {
    "AUTORISATION": "Autorisation",
    "ENREGISTREMENT": "Enregistrement",
    "DECLARATION": "Déclaration",
    "DECLARATION_CONTROLE": "Déclaration avec contrôle",
}
SEVESO_LABELS_FR: Final[dict[str, str]] = {
    "SEUIL_HAUT": "Seveso seuil haut",
    "SEUIL_BAS": "Seveso seuil bas",
}
_TIMELINE_ACT_LABELS_FR: Final[dict[str, str]] = {
    "APMD_FORMAL_NOTICE": "Arrêté de mise en demeure",
    "LIFTING_ORDER": "Arrêté de levée",
    "INSPECTION_REPORT": "Rapport d'inspection DREAL",
    "APC_COMPLEMENTARY_ORDER": "Arrêté préfectoral complémentaire",
    "AUTHORIZATION_ORDER": "Arrêté d'autorisation",
    "SANCTION_FINE_OR_SUSPENSION": "Arrêté de sanction",
}

_SCHEMA_SQL: Final[str] = """
CREATE TABLE sites (
    site_id TEXT PRIMARY KEY,
    siret TEXT,
    siren TEXT,
    name TEXT NOT NULL,
    city TEXT NOT NULL,
    dept TEXT NOT NULL,
    address TEXT NOT NULL,
    postal_code TEXT NOT NULL,
    regime TEXT NOT NULL,
    seveso TEXT NOT NULL,
    is_ied INTEGER NOT NULL,
    dreal TEXT NOT NULL,
    activity_status TEXT NOT NULL,
    is_national_priority INTEGER NOT NULL,
    naf_code TEXT,
    act_date TEXT,
    status_code TEXT NOT NULL,
    status_label TEXT NOT NULL,
    deadline_date TEXT,
    lifted_date TEXT,
    sanction_date TEXT,
    suspension_risk INTEGER NOT NULL,
    has_fine_or_astreinte INTEGER NOT NULL,
    administrative_fine_eur REAL,
    daily_astreinte_eur REAL,
    primary_category TEXT NOT NULL,
    pdf_url TEXT,
    pdf_doc_id TEXT,
    pdf_gcs_object TEXT,
    pdf_pages INTEGER,
    is_scanned INTEGER NOT NULL,
    verbatim_excerpt TEXT NOT NULL,
    georisques_date_maj TEXT,
    ai_summary TEXT NOT NULL,
    ai_summary_generated_at TEXT,
    ai_summary_model TEXT NOT NULL,
    ai_summary_fingerprint TEXT,
    stats_json TEXT NOT NULL,
    rubriques_json TEXT NOT NULL,
    ncs_json TEXT NOT NULL,
    timeline_json TEXT NOT NULL
);

CREATE INDEX idx_sites_siret ON sites(siret);
CREATE INDEX idx_sites_siren ON sites(siren);
CREATE INDEX idx_sites_dept ON sites(dept);
CREATE INDEX idx_sites_status_code ON sites(status_code);

CREATE VIRTUAL TABLE sites_fts USING fts5(
    site_id UNINDEXED,
    siret,
    siren,
    name,
    city,
    dept,
    primary_category,
    rubriques_text,
    ncs_text,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE catalog_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_INSERT_SITE_SQL: Final[str] = """
INSERT INTO sites (
    site_id, siret, siren, name, city, dept, address, postal_code,
    regime, seveso, is_ied, dreal, activity_status, is_national_priority,
    naf_code, act_date, status_code, status_label, deadline_date,
    lifted_date, sanction_date, suspension_risk, has_fine_or_astreinte,
    administrative_fine_eur, daily_astreinte_eur, primary_category,
    pdf_url, pdf_doc_id, pdf_gcs_object, pdf_pages, is_scanned,
    verbatim_excerpt, georisques_date_maj,
    ai_summary, ai_summary_generated_at, ai_summary_model, ai_summary_fingerprint,
    stats_json, rubriques_json, ncs_json, timeline_json
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?,
    ?, ?, ?, ?,
    ?, ?, ?,
    ?, ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?, ?, ?
)
"""

_INSERT_FTS_SQL: Final[str] = """
INSERT INTO sites_fts (
    site_id, siret, siren, name, city, dept, primary_category, rubriques_text, ncs_text
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_META_SQL: Final[str] = "INSERT INTO catalog_meta (key, value) VALUES (?, ?)"


def _clean_text(value: Any, *, max_length: int) -> str:
    """Coerce an arbitrary JSON value to a stripped string bounded by ``max_length``."""
    if value is None:
        return ""
    text = str(value).replace("\x00", "").strip()
    if len(text) > max_length:
        return text[:max_length].rstrip()
    return text


def _clean_optional_text(value: Any, *, max_length: int) -> str | None:
    """Coerce an optional string field, returning ``None`` when empty."""
    cleaned = _clean_text(value, max_length=max_length)
    return cleaned if cleaned else None


def _parse_date(value: Any) -> date | None:
    """Parse an ISO calendar date string (``YYYY-MM-DD``) or return ``None``."""
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if len(cleaned) < 10:
        return None
    try:
        return date.fromisoformat(cleaned[:10])
    except ValueError:
        return None


def _parse_utc_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string into timezone-aware UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _sanitize_georisques_url(value: Any) -> str | None:
    """Allow strictly official Géorisques HTTPS URLs; strip any other origin."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None
    if not cleaned.startswith(GEORISQUES_PDF_URL_PREFIX):
        return None
    return cleaned


def _sanitize_pdf_doc_id(value: Any) -> str | None:
    """Allow strictly opaque lowercase hex PDF document identifiers."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    return cleaned if PDF_DOC_ID_PATTERN.fullmatch(cleaned) else None


def _sanitize_pdf_gcs_object(value: Any) -> str | None:
    """Allow strictly immutable GCS mirror object paths under ``pdfs/``."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned if PDF_GCS_OBJECT_PATTERN.fullmatch(cleaned) else None


def _resolve_mirror_metadata(
    source_pdf_url: str | None,
    raw_doc_id: Any,
    raw_gcs_object: Any,
    pdf_index: Mapping[str, str] | None,
) -> tuple[str | None, str | None]:
    """Resolve a verified ``(pdf_doc_id, pdf_gcs_object)`` pair or ``(None, None)``."""
    gcs_object = _sanitize_pdf_gcs_object(raw_gcs_object)
    if gcs_object is None and source_pdf_url and pdf_index is not None:
        gcs_object = _sanitize_pdf_gcs_object(pdf_index.get(source_pdf_url))
    if gcs_object is None:
        return None, None

    doc_id = _sanitize_pdf_doc_id(raw_doc_id)
    if doc_id is None:
        if source_pdf_url:
            doc_id = compute_pdf_doc_id(source_pdf_url)
        else:
            doc_id = compute_pdf_doc_id(gcs_object)
    return doc_id, gcs_object


def _clean_siret(value: Any) -> str | None:
    """Normalize a 14-digit SIRET string or return ``None`` if invalid."""
    if value is None:
        return None
    digits = re.sub(r"[\s.\-]", "", str(value))
    return digits if SIRET_PATTERN.fullmatch(digits) else None


def _clean_siren(value: Any, *, fallback_siret: str | None) -> str | None:
    """Normalize a 9-digit SIREN string, falling back to ``fallback_siret[:9]``."""
    if value is not None:
        digits = re.sub(r"[\s.\-]", "", str(value))
        if SIREN_PATTERN.fullmatch(digits):
            return digits
    if fallback_siret is not None:
        return fallback_siret[:9]
    return None


def _coerce_int(value: Any, *, min_value: int) -> int | None:
    """Coerce an integer value enforcing ``value >= min_value``."""
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= min_value else None


def _coerce_float(value: Any, *, min_value: float | None = None) -> float | None:
    """Coerce a float value with an optional lower bound."""
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if min_value is not None and parsed < min_value:
        return None
    return parsed


def _normalize_status_code(raw_code: Any) -> EnforcementStatusCode:
    """Normalize raw enforcement status code against the closed domain allowlist."""
    if isinstance(raw_code, str):
        upper = raw_code.strip().upper()
        if upper in VALID_STATUS_CODES:
            return cast(EnforcementStatusCode, upper)
    return "NONE"


def _as_dict(value: Any) -> dict[str, Any]:
    """Return ``value`` if it is a mapping, else an empty dictionary."""
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    """Return ``value`` if it is a list, else an empty list."""
    return value if isinstance(value, list) else []


def _format_profile_fr(regime: str, seveso: str, is_ied: bool) -> str:
    """Format a concise French regulatory classification profile label."""
    parts: list[str] = []
    regime_label = REGIME_LABELS_FR.get(regime.upper(), regime.strip())
    if regime_label:
        parts.append(regime_label)
    seveso_label = SEVESO_LABELS_FR.get(seveso.upper())
    if seveso_label:
        parts.append(seveso_label)
    if is_ied:
        parts.append("IED")
    return ", ".join(parts) if parts else "ICPE"


def _format_date_fr(value: date) -> str:
    """Format a calendar date in French ``DD/MM/YYYY`` notation."""
    return value.strftime("%d/%m/%Y")


def build_site_ai_summary(dossier: SiteDossier) -> str:
    """Generate a deterministic 2-3 sentence factual French summary for a site.

    Summarizes public Géorisques inspections, prefectural acts, APMD status,
    compliance deadlines, and L.171-8 II suspension mentions. Never certifies
    regulatory compliance.

    Args:
        dossier: Normalized ``SiteDossier`` (``ai_summary`` may be empty).

    Returns:
        Deterministic French factual synthesis suitable for pre-indexed display.
    """
    profile = _format_profile_fr(dossier.regime, dossier.seveso, dossier.is_ied)
    dreal_bit = f", suivi par {dossier.dreal}" if dossier.dreal else ""
    st = dossier.stats
    insp_word = "inspection" if st.inspections_total == 1 else "inspections"
    act_word = "acte publié" if st.acts_total == 1 else "actes publiés"
    apmd_word = "mise en demeure" if st.apmd_total == 1 else "mises en demeure"
    lift_word = "levée" if st.lifting_total == 1 else "levées"

    sentence_1 = (
        f"Établissement classé {profile}{dreal_bit}, recensant "
        f"{st.inspections_total} {insp_word} et {st.acts_total} {act_word} "
        f"sur Géorisques ({st.apmd_total} {apmd_word}, {st.lifting_total} {lift_word})."
    )

    theme = CATEGORY_LABELS_FR.get(dossier.primary_category, "prescriptions ICPE")
    suspension_clause = (
        ", avec mention expresse de suspension visée (art. L.171-8 II)"
        if dossier.suspension_risk
        else ""
    )

    if dossier.status_code == "OVERDUE":
        act_ref = f" du {_format_date_fr(dossier.act_date)}" if dossier.act_date else ""
        deadline_ref = (
            f" présente une échéance au {_format_date_fr(dossier.deadline_date)} "
            "dépassée sans arrêté de levée publié"
            if dossier.deadline_date
            else " présente une échéance dépassée sans arrêté de levée publié"
        )
        sentence_2 = (
            f"L'arrêté de mise en demeure{act_ref} ({theme}){deadline_ref}{suspension_clause}."
        )
        sentence_3 = (
            "Synthèse factuelle établie à partir des actes publics Géorisques, "
            "ne vaut pas attestation de conformité."
        )
    elif dossier.status_code == "OPEN":
        act_ref = f" du {_format_date_fr(dossier.act_date)}" if dossier.act_date else ""
        deadline_ref = (
            f", avec échéance fixée au {_format_date_fr(dossier.deadline_date)}"
            if dossier.deadline_date
            else ", sans échéance chiffrée publiée"
        )
        open_suspension = (
            " et mention expresse de suspension visée (art. L.171-8 II)"
            if dossier.suspension_risk
            else ""
        )
        sentence_2 = (
            f"Une mise en demeure{act_ref} ({theme}) est en cours sans levée publiée"
            f"{deadline_ref}{open_suspension}."
        )
        sentence_3 = (
            "Synthèse factuelle établie à partir des actes publics Géorisques, "
            "ne vaut pas attestation de conformité."
        )
    elif dossier.status_code == "SANCTIONED":
        date_ref = dossier.sanction_date or dossier.act_date
        date_text = f" du {_format_date_fr(date_ref)}" if date_ref else ""
        sentence_2 = (
            f"Une mesure de sanction administrative{date_text} ({theme}) figure "
            f"au dossier public{suspension_clause}."
        )
        sentence_3 = (
            "Synthèse factuelle établie à partir des actes publics Géorisques, "
            "ne vaut pas attestation de conformité."
        )
    elif dossier.status_code == "LIFTED":
        lifted_ref = f" le {_format_date_fr(dossier.lifted_date)}" if dossier.lifted_date else ""
        sentence_2 = (
            f"Un arrêté de levée de mise en demeure a été publié{lifted_ref} sur Géorisques."
        )
        sentence_3 = (
            "Cette synthèse reflète uniquement les actes publics publiés "
            "et ne vaut pas attestation de conformité."
        )
    else:
        sentence_2 = (
            "Aucune mise en demeure active n'est recensée dans les actes publics indexés à date."
        )
        sentence_3 = (
            "Cette synthèse reflète uniquement les actes publics publiés "
            "et ne vaut pas attestation de conformité."
        )

    return f"{sentence_1} {sentence_2} {sentence_3}"


def _normalize_non_conformities(raw_list: list[Any]) -> tuple[NonConformity, ...]:
    """Validate and normalize non-conformity entries extracted from APMD PDFs."""
    items: list[NonConformity] = []
    for raw in raw_list:
        entry = _as_dict(raw)
        category = _clean_text(entry.get("category"), max_length=128) or "OTHER"
        severity = _clean_text(entry.get("severity"), max_length=32) or "MAJOR"
        items.append(
            NonConformity(
                category=category,
                severity=severity,
                summary=_clean_text(entry.get("summary"), max_length=4000),
                compliance_deadline_date=_parse_date(entry.get("compliance_deadline_date")),
                compliance_deadline_months=_coerce_int(
                    entry.get("compliance_deadline_months"), min_value=0
                ),
                referenced_article=_clean_optional_text(
                    entry.get("referenced_article"), max_length=500
                ),
                source_pdf_page=_coerce_int(entry.get("source_pdf_page"), min_value=1),
            )
        )
    return tuple(items)


def _normalize_rubriques(
    raw_detailed: list[Any],
    raw_codes: list[Any],
) -> tuple[tuple[RubriqueDetail, ...], str]:
    """Normalize ICPE rubriques and build the FTS5 searchable rubriques string."""
    details: list[RubriqueDetail] = []
    fts_parts: list[str] = []

    for code_raw in raw_codes:
        code_str = _clean_text(code_raw, max_length=32)
        if code_str:
            fts_parts.append(code_str)

    for raw in raw_detailed:
        entry = _as_dict(raw)
        code = _clean_text(entry.get("code"), max_length=32)
        if not code:
            continue
        nature = _clean_text(entry.get("nature"), max_length=1000)
        regime = _clean_text(entry.get("regime"), max_length=64)
        detail = RubriqueDetail(
            code=code,
            alinea=_clean_optional_text(entry.get("alinea"), max_length=64),
            nature=nature,
            regime=regime,
            quantity=_coerce_float(entry.get("quantity")),
            unit=_clean_optional_text(entry.get("unit"), max_length=64),
            status_date=_parse_date(entry.get("status_date")),
        )
        details.append(detail)
        fts_parts.extend(part for part in (code, nature, regime) if part)

    return tuple(details), " ".join(fts_parts)


def _normalize_timeline(
    raw_list: list[Any],
    *,
    pdf_index: Mapping[str, str] | None = None,
) -> tuple[tuple[TimelineEvent, ...], list[str]]:
    """Normalize chronological inspection/act timeline entries and FTS text tokens."""
    events: list[TimelineEvent] = []
    extra_fts: list[str] = []

    for raw in raw_list:
        entry = _as_dict(raw)
        event_date = _parse_date(entry.get("date"))
        act_type = _clean_text(entry.get("act_type"), max_length=64)
        if event_date is None or not act_type:
            continue

        # Support both nested ocr_summary (sample_250.json) and flattened payloads.
        ocr = _as_dict(entry.get("ocr_summary"))
        summary = _clean_optional_text(
            ocr.get("summary") if "summary" in ocr else entry.get("summary"),
            max_length=4000,
        )
        raw_themes = ocr.get("themes") if "themes" in ocr else entry.get("themes")
        themes = tuple(
            cleaned
            for cleaned in (_clean_text(t, max_length=128) for t in _as_list(raw_themes))
            if cleaned
        )
        major_nc = _coerce_int(
            ocr.get("major_non_conformities_count")
            if "major_non_conformities_count" in ocr
            else entry.get("major_non_conformities_count"),
            min_value=0,
        )
        minor_obs = _coerce_int(
            ocr.get("minor_observations_count")
            if "minor_observations_count" in ocr
            else entry.get("minor_observations_count"),
            min_value=0,
        )
        followup = _clean_optional_text(
            ocr.get("inspector_followup")
            if "inspector_followup" in ocr
            else entry.get("inspector_followup"),
            max_length=128,
        )
        source_page = _coerce_int(
            ocr.get("source_pdf_page")
            if "source_pdf_page" in ocr
            else entry.get("source_pdf_page"),
            min_value=1,
        )
        lifted_date = _parse_date(
            ocr.get("lifted_apmd_date")
            if "lifted_apmd_date" in ocr
            else entry.get("lifted_apmd_date")
        )

        source_pdf_url = _sanitize_georisques_url(entry.get("source_pdf_url"))
        ev_doc_id, ev_gcs_object = _resolve_mirror_metadata(
            source_pdf_url,
            entry.get("pdf_doc_id"),
            entry.get("pdf_gcs_object"),
            pdf_index,
        )
        event = TimelineEvent(
            date=event_date,
            act_type=act_type,
            title=_clean_optional_text(entry.get("title"), max_length=500),
            source_pdf_url=source_pdf_url,
            pdf_doc_id=ev_doc_id,
            pdf_gcs_object=ev_gcs_object,
            ocr_status=_clean_optional_text(entry.get("ocr_status"), max_length=64),
            source_pdf_pages=_coerce_int(entry.get("source_pdf_pages"), min_value=1),
            source_pdf_is_scanned=(
                bool(entry["source_pdf_is_scanned"])
                if entry.get("source_pdf_is_scanned") is not None
                else None
            ),
            summary=summary,
            major_non_conformities_count=major_nc,
            minor_observations_count=minor_obs,
            inspector_followup=followup,
            themes=themes,
            source_pdf_page=source_page,
            lifted_apmd_date=lifted_date,
        )
        events.append(event)
        if summary:
            extra_fts.append(summary)
        extra_fts.extend(themes)

    events.sort(
        key=lambda ev: (ev.date, ev.act_type, ev.title or "", ev.source_pdf_url or ""),
        reverse=True,
    )

    # Deduplicate identical timeline rows (same date, act_type, and PDF URL or exact text),
    # preferring the entry carrying richer extracted metadata (summary/mirror).
    deduped_by_key: dict[tuple[date, str, str, str], TimelineEvent] = {}
    ordered_keys: list[tuple[date, str, str, str]] = []
    for ev in events:
        if ev.source_pdf_url:
            dedup_key = (ev.date, ev.act_type, ev.source_pdf_url, "")
        else:
            dedup_key = (
                ev.date,
                ev.act_type,
                (ev.title or "").strip().casefold(),
                ev.summary or "",
            )
        existing = deduped_by_key.get(dedup_key)
        if existing is None:
            deduped_by_key[dedup_key] = ev
            ordered_keys.append(dedup_key)
        else:
            ev_richness = (bool(ev.summary), bool(ev.pdf_doc_id), bool(ev.title))
            existing_richness = (
                bool(existing.summary),
                bool(existing.pdf_doc_id),
                bool(existing.title),
            )
            if ev_richness > existing_richness:
                deduped_by_key[dedup_key] = ev

    deduped_events = [deduped_by_key[key] for key in ordered_keys]

    # Disambiguate distinct same-day, same-type entries sharing identical display titles
    # (e.g., two separate inspection PDFs published the same day on Géorisques).
    group_totals: dict[tuple[date, str, str], int] = {}
    for ev in deduped_events:
        group_key = (ev.date, ev.act_type, (ev.title or "").strip().casefold())
        group_totals[group_key] = group_totals.get(group_key, 0) + 1

    group_seen: dict[tuple[date, str, str], int] = {}
    disambiguated: list[TimelineEvent] = []
    for ev in deduped_events:
        group_key = (ev.date, ev.act_type, (ev.title or "").strip().casefold())
        total_in_group = group_totals[group_key]
        if total_in_group > 1:
            seq_idx = group_seen.get(group_key, 0) + 1
            group_seen[group_key] = seq_idx
            base_title = (
                ev.title.strip()
                if ev.title and ev.title.strip()
                else _TIMELINE_ACT_LABELS_FR.get(ev.act_type, ev.act_type)
            )
            suffix = f" — document {seq_idx}/{total_in_group}"
            labeled_title = f"{base_title[: max(0, 500 - len(suffix))]}{suffix}"
            disambiguated.append(ev.model_copy(update={"title": labeled_title}))
        else:
            disambiguated.append(ev)

    return tuple(disambiguated), extra_fts


def _normalize_stats(raw_stats: dict[str, Any]) -> SiteStats:
    """Normalize aggregate inspection/act statistics for an establishment."""
    return SiteStats(
        inspections_total=_coerce_int(raw_stats.get("inspections_total"), min_value=0) or 0,
        inspections_2025_2026=(
            _coerce_int(raw_stats.get("inspections_2025_2026"), min_value=0) or 0
        ),
        acts_total=_coerce_int(raw_stats.get("acts_total"), min_value=0) or 0,
        apmd_total=_coerce_int(raw_stats.get("apmd_total"), min_value=0) or 0,
        lifting_total=_coerce_int(raw_stats.get("lifting_total"), min_value=0) or 0,
        sanction_total=_coerce_int(raw_stats.get("sanction_total"), min_value=0) or 0,
        apc_total=_coerce_int(raw_stats.get("apc_total"), min_value=0) or 0,
        last_inspection_date=_parse_date(raw_stats.get("last_inspection_date")),
        first_record_date=_parse_date(raw_stats.get("first_record_date")),
        ocr_documents_count=_coerce_int(raw_stats.get("ocr_documents_count"), min_value=0) or 0,
        latest_inspection_major_nc=_coerce_int(
            raw_stats.get("latest_inspection_major_nc"), min_value=0
        ),
    )


def _normalize_record(
    raw: dict[str, Any],
    *,
    pdf_index: Mapping[str, str] | None = None,
) -> tuple[SiteDossier, str, str] | None:
    """Normalize one raw Géorisques JSON record into a validated ``SiteDossier``.

    Returns:
        Tuple of ``(dossier, rubriques_fts_text, ncs_fts_text)``, or ``None`` if
        ``site_id`` is missing or malformed.
    """
    site_id = _clean_text(raw.get("site_id"), max_length=32)
    if not SITE_ID_PATTERN.fullmatch(site_id):
        return None

    siret = _clean_siret(raw.get("siret"))
    siren = _clean_siren(raw.get("siren"), fallback_siret=siret)
    name = _clean_text(raw.get("establishment_name") or raw.get("name"), max_length=300) or site_id

    location = _as_dict(raw.get("location"))
    classification = _as_dict(raw.get("classification"))
    site_profile = _as_dict(raw.get("site_profile"))
    enforcement = _as_dict(raw.get("enforcement_status"))
    financial = _as_dict(raw.get("financial_exposure"))

    non_conformities = _normalize_non_conformities(_as_list(raw.get("non_conformities")))
    rubriques, rubriques_text = _normalize_rubriques(
        _as_list(raw.get("rubriques_detailed")),
        _as_list(classification.get("rubriques")),
    )
    timeline, timeline_fts_parts = _normalize_timeline(
        _as_list(raw.get("timeline")),
        pdf_index=pdf_index,
    )
    stats = _normalize_stats(_as_dict(raw.get("site_stats")))

    status_code = _normalize_status_code(enforcement.get("code"))
    status_label = (
        _clean_text(enforcement.get("label_fr"), max_length=200)
        or DEFAULT_STATUS_LABELS_FR[status_code]
    )
    primary_category = non_conformities[0].category if non_conformities else ""
    verbatim_excerpt = _clean_text(raw.get("verbatim_excerpt"), max_length=4000)
    primary_pdf_url = _sanitize_georisques_url(
        raw.get("source_pdf_url") or enforcement.get("evidence_pdf_url")
    )
    primary_doc_id, primary_gcs_object = _resolve_mirror_metadata(
        primary_pdf_url,
        raw.get("pdf_doc_id"),
        raw.get("pdf_gcs_object"),
        pdf_index,
    )

    base_dossier = SiteDossier(
        site_id=site_id,
        siret=siret,
        siren=siren,
        name=name,
        city=_clean_text(location.get("municipality"), max_length=200),
        dept=_clean_text(location.get("department"), max_length=16),
        address=_clean_text(location.get("address"), max_length=500),
        postal_code=_clean_text(location.get("postal_code"), max_length=16),
        regime=_clean_text(classification.get("regime"), max_length=64),
        seveso=_clean_text(classification.get("seveso_status"), max_length=64) or "NON_SEVESO",
        is_ied=bool(classification.get("is_ied", False)),
        dreal=_clean_text(site_profile.get("dreal_service"), max_length=128),
        activity_status=_clean_text(site_profile.get("activity_status"), max_length=200),
        is_national_priority=bool(site_profile.get("is_national_priority", False)),
        naf_code=_clean_optional_text(site_profile.get("naf_code"), max_length=16),
        act_date=_parse_date(raw.get("act_date")),
        status_code=status_code,
        status_label=status_label,
        deadline_date=_parse_date(enforcement.get("earliest_deadline_date")),
        lifted_date=_parse_date(enforcement.get("lifted_date")),
        sanction_date=_parse_date(enforcement.get("sanction_date")),
        suspension_risk=bool(financial.get("suspension_risk", False)),
        has_fine_or_astreinte=bool(financial.get("has_fine_or_astreinte", False)),
        administrative_fine_eur=_coerce_float(
            financial.get("administrative_fine_eur"), min_value=0.0
        ),
        daily_astreinte_eur=_coerce_float(financial.get("daily_astreinte_eur"), min_value=0.0),
        primary_category=primary_category,
        pdf_url=primary_pdf_url,
        pdf_doc_id=primary_doc_id,
        pdf_gcs_object=primary_gcs_object,
        pdf_pages=_coerce_int(raw.get("source_pdf_pages"), min_value=1),
        is_scanned=bool(raw.get("source_pdf_is_scanned", False)),
        verbatim_excerpt=verbatim_excerpt,
        ai_summary="",
        georisques_date_maj=_parse_date(raw.get("georisques_date_maj")),
        stats=stats,
        rubriques=rubriques,
        non_conformities=non_conformities,
        timeline=timeline,
    )
    precomputed_summary = _clean_text(raw.get("ai_summary"), max_length=4000)
    if precomputed_summary:
        ai_summary = precomputed_summary
        ai_summary_generated_at = _parse_utc_datetime(raw.get("ai_summary_generated_at"))
        ai_summary_model = (
            _clean_text(raw.get("ai_summary_model"), max_length=64) or "gemini-helium"
        )
        ai_summary_fingerprint = _clean_optional_text(
            raw.get("ai_summary_fingerprint"), max_length=64
        )
    else:
        ai_summary = build_site_ai_summary(base_dossier)
        ai_summary_generated_at = None
        ai_summary_model = "deterministic"
        ai_summary_fingerprint = None

    dossier = base_dossier.model_copy(
        update={
            "ai_summary": ai_summary,
            "ai_summary_generated_at": ai_summary_generated_at,
            "ai_summary_model": ai_summary_model,
            "ai_summary_fingerprint": ai_summary_fingerprint,
        }
    )

    ncs_parts: list[str] = []
    if verbatim_excerpt:
        ncs_parts.append(verbatim_excerpt)
    for nc in non_conformities:
        ncs_parts.append(nc.category)
        if nc.summary:
            ncs_parts.append(nc.summary)
        if nc.referenced_article:
            ncs_parts.append(nc.referenced_article)
    ncs_parts.extend(timeline_fts_parts)

    return dossier, rubriques_text, " ".join(ncs_parts)


def _load_source_payload(source_path: Path) -> tuple[list[dict[str, Any]], str, str]:
    """Load JSON envelope, JSON array, or JSONL source records from disk.

    Args:
        source_path: Input path containing JSON or JSONL ICPE records.

    Returns:
        Tuple of ``(raw_records, synced_at_raw, source_attribution)``.

    Raises:
        CatalogUnavailableError: If the file is missing or cannot be parsed.
    """
    if not source_path.is_file():
        msg = f"Catalog source file not found: {source_path}"
        raise CatalogUnavailableError(msg)

    raw_text = source_path.read_text(encoding="utf-8")
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    synced_at_raw = now_iso
    attribution = DEFAULT_SOURCE_ATTRIBUTION

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        records: list[dict[str, Any]] = []
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError as exc:
                msg = "Invalid JSONL line in catalog source file."
                raise CatalogUnavailableError(msg) from exc
            if isinstance(item, dict):
                records.append(item)
        return records, synced_at_raw, attribution

    if isinstance(parsed, dict):
        if isinstance(parsed.get("generated_at"), str) and parsed["generated_at"].strip():
            synced_at_raw = parsed["generated_at"].strip()
        if (
            isinstance(parsed.get("source_attribution"), str)
            and parsed["source_attribution"].strip()
        ):
            attribution = parsed["source_attribution"].strip()
        raw_records = parsed.get("records")
        if not isinstance(raw_records, list):
            msg = "JSON catalog object must contain a 'records' list."
            raise CatalogUnavailableError(msg)
        return [r for r in raw_records if isinstance(r, dict)], synced_at_raw, attribution

    if isinstance(parsed, list):
        return [r for r in parsed if isinstance(r, dict)], synced_at_raw, attribution

    msg = "Unsupported catalog source JSON root type."
    raise CatalogUnavailableError(msg)


def _write_gzip_atomic(source_sqlite: Path, output_gz: Path) -> None:
    """Compress ``source_sqlite`` into ``output_gz`` atomically via temp file."""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=output_gz.parent,
            prefix=".catalog-",
            suffix=".sqlite.gz.tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            with (
                gzip.GzipFile(fileobj=tmp_file, mode="wb", compresslevel=6, mtime=0) as gz_out,
                source_sqlite.open("rb") as src,
            ):
                while chunk := src.read(65536):
                    gz_out.write(chunk)
        os.replace(tmp_path, output_gz)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def build_catalog_from_records(
    raw_records: Sequence[dict[str, Any]],
    output_sqlite: Path | str,
    *,
    synced_at_raw: str | None = None,
    source_attribution: str = DEFAULT_SOURCE_ATTRIBUTION,
    georisques_upstream_ok: bool = True,
    pdf_index: Mapping[str, str] | None = None,
    write_gzip: bool = False,
) -> CatalogMeta:
    """Compile in-memory Géorisques record dicts atomically into SQLite FTS5.

    Args:
        raw_records: Sequence of raw Géorisques establishment record dicts.
        output_sqlite: Destination SQLite database file path.
        synced_at_raw: Optional ISO-8601 UTC timestamp string.
        source_attribution: Etalab v2.0 source attribution text.
        georisques_upstream_ok: Whether the last Géorisques upstream sync succeeded.
        pdf_index: Optional mapping of canonical PDF URL to mirrored GCS object path.
        write_gzip: When True, also emit ``<output_sqlite>.gz`` atomically.

    Returns:
        ``CatalogMeta`` describing the compiled catalog.

    Raises:
        CatalogUnavailableError: If SQLite compilation or integrity verification fails.
    """
    resolved_synced_at = (
        synced_at_raw.strip()
        if isinstance(synced_at_raw, str) and synced_at_raw.strip()
        else datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )
    out_path = Path(output_sqlite)

    deduped: dict[str, tuple[SiteDossier, str, str]] = {}
    mirrored_objects: set[str] = set()
    for raw in raw_records:
        normalized = _normalize_record(raw, pdf_index=pdf_index)
        if normalized is not None:
            dossier, rubriques_text, ncs_text = normalized
            deduped[dossier.site_id] = (dossier, rubriques_text, ncs_text)

    for dossier, _, _ in deduped.values():
        if dossier.pdf_gcs_object:
            mirrored_objects.add(dossier.pdf_gcs_object)
        for ev in dossier.timeline:
            if ev.pdf_gcs_object:
                mirrored_objects.add(ev.pdf_gcs_object)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_sqlite_path: Path | None = None
    conn: sqlite3.Connection | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=out_path.parent,
            prefix=".catalog-",
            suffix=".sqlite.tmp",
            delete=False,
        ) as tmp_file:
            tmp_sqlite_path = Path(tmp_file.name)

        conn = sqlite3.connect(str(tmp_sqlite_path))
        conn.execute("PRAGMA journal_mode = DELETE")
        conn.execute("PRAGMA synchronous = FULL")
        conn.executescript(_SCHEMA_SQL)

        with conn:
            for dossier, rubriques_text, ncs_text in deduped.values():
                conn.execute(
                    _INSERT_SITE_SQL,
                    (
                        dossier.site_id,
                        dossier.siret,
                        dossier.siren,
                        dossier.name,
                        dossier.city,
                        dossier.dept,
                        dossier.address,
                        dossier.postal_code,
                        dossier.regime,
                        dossier.seveso,
                        1 if dossier.is_ied else 0,
                        dossier.dreal,
                        dossier.activity_status,
                        1 if dossier.is_national_priority else 0,
                        dossier.naf_code,
                        dossier.act_date.isoformat() if dossier.act_date else None,
                        dossier.status_code,
                        dossier.status_label,
                        dossier.deadline_date.isoformat() if dossier.deadline_date else None,
                        dossier.lifted_date.isoformat() if dossier.lifted_date else None,
                        dossier.sanction_date.isoformat() if dossier.sanction_date else None,
                        1 if dossier.suspension_risk else 0,
                        1 if dossier.has_fine_or_astreinte else 0,
                        dossier.administrative_fine_eur,
                        dossier.daily_astreinte_eur,
                        dossier.primary_category,
                        dossier.pdf_url,
                        dossier.pdf_doc_id,
                        dossier.pdf_gcs_object,
                        dossier.pdf_pages,
                        1 if dossier.is_scanned else 0,
                        dossier.verbatim_excerpt,
                        (
                            dossier.georisques_date_maj.isoformat()
                            if dossier.georisques_date_maj
                            else None
                        ),
                        dossier.ai_summary,
                        (
                            dossier.ai_summary_generated_at.isoformat().replace("+00:00", "Z")
                            if dossier.ai_summary_generated_at
                            else None
                        ),
                        dossier.ai_summary_model,
                        dossier.ai_summary_fingerprint,
                        dossier.stats.model_dump_json(),
                        json.dumps([r.model_dump(mode="json") for r in dossier.rubriques]),
                        json.dumps([n.model_dump(mode="json") for n in dossier.non_conformities]),
                        json.dumps([t.model_dump(mode="json") for t in dossier.timeline]),
                    ),
                )
                conn.execute(
                    _INSERT_FTS_SQL,
                    (
                        dossier.site_id,
                        dossier.siret or "",
                        dossier.siren or "",
                        dossier.name,
                        dossier.city,
                        dossier.dept,
                        dossier.primary_category,
                        rubriques_text,
                        ncs_text,
                    ),
                )

            meta_rows = [
                ("synced_at", resolved_synced_at),
                ("source_count", str(len(deduped))),
                ("mirrored_pdf_count", str(len(mirrored_objects))),
                ("georisques_upstream_ok", "true" if georisques_upstream_ok else "false"),
                ("schema_version", CATALOG_SCHEMA_VERSION),
                ("source_attribution", source_attribution),
            ]
            conn.executemany(_INSERT_META_SQL, meta_rows)

        quick_check = conn.execute("PRAGMA quick_check").fetchall()
        if quick_check != [("ok",)]:
            msg = "Compiled SQLite catalog failed PRAGMA quick_check."
            raise CatalogUnavailableError(msg)

        conn.close()
        conn = None
        os.replace(tmp_sqlite_path, out_path)
        tmp_sqlite_path = None
    except CatalogUnavailableError:
        if conn is not None:
            conn.close()
        if tmp_sqlite_path is not None and tmp_sqlite_path.exists():
            tmp_sqlite_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if conn is not None:
            conn.close()
        if tmp_sqlite_path is not None and tmp_sqlite_path.exists():
            tmp_sqlite_path.unlink(missing_ok=True)
        msg = "Failed to compile SQLite ICPE catalog."
        raise CatalogUnavailableError(msg) from exc

    if write_gzip:
        gz_path = out_path.with_suffix(f"{out_path.suffix}.gz")
        _write_gzip_atomic(out_path, gz_path)

    return CatalogMeta(
        synced_at=_parse_utc_datetime(resolved_synced_at),
        synced_at_raw=resolved_synced_at,
        source_count=len(deduped),
        mirrored_pdf_count=len(mirrored_objects),
        georisques_upstream_ok=georisques_upstream_ok,
        schema_version=CATALOG_SCHEMA_VERSION,
        source_attribution=source_attribution,
    )


def build_catalog_from_json(
    source_path: Path | str,
    output_sqlite: Path | str,
    *,
    write_gzip: bool = False,
    pdf_index: Mapping[str, str] | None = None,
    georisques_upstream_ok: bool = True,
) -> CatalogMeta:
    """Compile Géorisques JSON/JSONL records atomically into a SQLite FTS5 catalog.

    Writes into a sibling temporary file, verifies ``PRAGMA quick_check``, and
    replaces ``output_sqlite`` via ``os.replace``. Optionally emits a companion
    ``.sqlite.gz`` archive atomically.

    Args:
        source_path: Path to ``sample_250.json`` or compatible JSON/JSONL dataset.
        output_sqlite: Destination SQLite database file path.
        write_gzip: When True, also emit ``<output_sqlite>.gz``.
        pdf_index: Optional mapping of canonical PDF URL to mirrored GCS object path.
        georisques_upstream_ok: Upstream sync health flag recorded in ``catalog_meta``.

    Returns:
        ``CatalogMeta`` describing the compiled catalog.

    Raises:
        CatalogUnavailableError: If input reading, SQLite compilation, or
            integrity verification fails.
    """
    src_path = Path(source_path)
    raw_records, synced_at_raw, attribution = _load_source_payload(src_path)
    return build_catalog_from_records(
        raw_records,
        output_sqlite,
        synced_at_raw=synced_at_raw,
        source_attribution=attribution,
        georisques_upstream_ok=georisques_upstream_ok,
        pdf_index=pdf_index,
        write_gzip=write_gzip,
    )


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for ``python -m vigilsite.catalog.builder``."""
    parser = argparse.ArgumentParser(
        description="Build pre-indexed SQLite FTS5 ICPE catalog from JSON/JSONL."
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to input JSON or JSONL dataset (e.g. sample/sandbox/data/sample_250.json).",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Destination path for compiled catalog.sqlite.",
    )
    parser.add_argument(
        "--gzip",
        action="store_true",
        help="Also write companion <output>.gz archive atomically.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for building the SQLite FTS5 ICPE catalog."""
    args = _parse_args(argv)
    build_catalog_from_json(args.input, args.output, write_gzip=bool(args.gzip))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
