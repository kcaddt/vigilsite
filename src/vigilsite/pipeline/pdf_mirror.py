"""Géorisques document taxonomy, Scope S1/S2 mirror policy, and GCS archiver.

Implements the empirical 11-category classification of Géorisques ICPE
documents and idempotent SHA-256 archiving into private bucket
``gs://vigilsite-lakehouse/pdfs/{kind}/{year}/{url_sha256}.pdf``.
"""

from __future__ import annotations

import hashlib
import logging
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Literal

import google.cloud.storage as gcs_storage

from vigilsite.catalog.builder import DEFAULT_SOURCE_ATTRIBUTION
from vigilsite.domain.models import PDF_GCS_OBJECT_PATTERN, compute_pdf_doc_id
from vigilsite.pipeline.georisques_client import (
    MAX_PDF_DOWNLOAD_BYTES,
    PDF_MAGIC_BYTES,
    PdfValidationError,
    parse_georisques_date,
    validate_georisques_pdf_url,
)

logger = logging.getLogger(__name__)

DocumentKind = Literal[
    "apmd",
    "levee",
    "urgence",
    "conservatoire",
    "sanction",
    "inspection",
    "operating_decree",
    "ignored",
]
MirrorScope = Literal["s1", "s2"]
OcrScope = Literal["enforcement-only", "s1-full"]
DEFAULT_MIN_ENFORCEMENT_YEAR: Final[int] = 2025

ENFORCEMENT_KINDS: Final[frozenset[DocumentKind]] = frozenset(
    {"apmd", "levee", "urgence", "conservatoire", "sanction"}
)
KIND_TO_ACT_TYPE: Final[dict[DocumentKind, str]] = {
    "apmd": "APMD_FORMAL_NOTICE",
    "levee": "LIFTING_ORDER",
    "urgence": "SANCTION_FINE_OR_SUSPENSION",
    "conservatoire": "SANCTION_FINE_OR_SUSPENSION",
    "sanction": "SANCTION_FINE_OR_SUSPENSION",
    "inspection": "INSPECTION_REPORT",
    "operating_decree": "APC_COMPLEMENTARY_ORDER",
    "ignored": "OTHER",
}

_APMD_WORD_RE: Final[re.Pattern[str]] = re.compile(r"(?<![a-z0-9])(apmd|med)(?![a-z0-9])")
_YEAR_RE: Final[re.Pattern[str]] = re.compile(r"^(\d{4})")


@dataclass(frozen=True)
class SiteDocumentRef:
    """Normalized reference to one Géorisques document attached to a site."""

    identifiant: str
    kind: DocumentKind
    act_type: str
    type_fichier: str
    act_date: str | None
    canonical_url: str
    source_kind: Literal["document_hors_inspection", "inspection"]


@dataclass(frozen=True)
class MirrorResult:
    """Outcome of ensuring one official PDF is archived in private GCS."""

    doc_id: str
    gcs_object: str
    status: Literal["uploaded", "already_mirrored", "dry_run"]
    size_bytes: int | None = None
    content_sha256: str | None = None


def _fold_ascii(text: str) -> str:
    """Fold French accents to lowercase ASCII for deterministic classification."""
    decomposed = unicodedata.normalize("NFKD", text)
    return decomposed.encode("ascii", "ignore").decode("ascii").lower()


def classify_georisques_document(
    type_fichier: str,
    nom_fichier: str = "",
    *,
    source_kind: str = "document_hors_inspection",
) -> DocumentKind:
    """Classify a Géorisques document into VigilSite's 8-bucket / 11-category taxonomy.

    ``source_kind == "inspection"`` always maps to ``"inspection"`` so inspection
    filenames referencing a prior formal notice (e.g. ``suivi_levee_MED.pdf``)
    never spoof prefectural orders.

    Args:
        type_fichier: Upstream Géorisques ``typeFichier`` label.
        nom_fichier: Upstream Géorisques ``nomFichier`` filename.
        source_kind: Either ``"inspection"`` or ``"document_hors_inspection"``.

    Returns:
        Normalized ``DocumentKind`` literal.
    """
    if source_kind == "inspection":
        return "inspection"

    folded_type = _fold_ascii(type_fichier)
    haystack = _fold_ascii(f"{type_fichier} {nom_fichier}")

    # 1. Lifting orders before APMD (names contain "mise en demeure").
    if any(tok in haystack for tok in ("levee", "abrogation")):
        return "levee"

    # 2. Emergency measures (AP mesures d'urgence).
    if "urgence" in haystack:
        return "urgence"

    # 3. Conservatory measures (AP mesures conservatoires).
    if "conservatoire" in haystack:
        return "conservatoire"

    # 4. Sanctions, fines, daily astreintes, suspensions, evaluation/remediation orders.
    if any(
        tok in haystack
        for tok in (
            "sanction",
            "amende",
            "astreinte",
            "consignation",
            "suspension",
            "fermeture",
            "remedes",
        )
    ):
        return "sanction"

    # 5. Formal notices (AP mise en demeure / legacy Arrêté de mise en demeure).
    if "mise en demeure" in haystack or _APMD_WORD_RE.search(haystack):
        return "apmd"

    # 6. Explicitly ignored low-signal / redundant categories.
    if any(
        tok in folded_type for tok in ("fiche seveso", "document de procedure", "autre", "autres")
    ):
        return "ignored"

    # 7. Operating / prescription / SUP decrees (HTML-ready on v2 Arrêtify; metadata-only in v1).
    if any(
        tok in haystack
        for tok in (
            "autorisation",
            "enregistrement",
            "complementaire",
            "prescription",
            "servitude",
            "arrete prefectoral",
        )
    ):
        return "operating_decree"

    return "ignored"


def _resolve_act_type(kind: DocumentKind, type_fichier: str) -> str:
    """Resolve VigilSite ``act_type`` enum from classified document kind."""
    if kind == "operating_decree":
        folded = _fold_ascii(type_fichier)
        if any(tok in folded for tok in ("autorisation", "enregistrement")):
            return "AUTHORIZATION_ORDER"
        return "APC_COMPLEMENTARY_ORDER"
    return KIND_TO_ACT_TYPE[kind]


def extract_site_documents(site: dict[str, Any]) -> list[SiteDocumentRef]:
    """Extract and URL-validate all documents from a raw Géorisques v1 site dict.

    Untrusted or non-HTTPS URLs are silently skipped.

    Args:
        site: Raw establishment dictionary returned by API Géorisques v1.

    Returns:
        List of validated ``SiteDocumentRef`` entries.
    """
    docs: list[SiteDocumentRef] = []
    seen_urls: set[str] = set()

    for raw_doc in site.get("documentsHorsInspection") or []:
        if not isinstance(raw_doc, dict):
            continue
        raw_url = raw_doc.get("urlFichier")
        ident = str(raw_doc.get("identifiantFichier") or "").strip()
        if not raw_url or not ident:
            continue
        try:
            canonical_url = validate_georisques_pdf_url(str(raw_url))
        except PdfValidationError:
            continue
        if canonical_url in seen_urls:
            continue
        seen_urls.add(canonical_url)

        type_fichier = str(raw_doc.get("typeFichier") or "").strip()
        nom_fichier = str(raw_doc.get("nomFichier") or "").strip()
        kind = classify_georisques_document(
            type_fichier,
            nom_fichier,
            source_kind="document_hors_inspection",
        )
        docs.append(
            SiteDocumentRef(
                identifiant=ident,
                kind=kind,
                act_type=_resolve_act_type(kind, type_fichier),
                type_fichier=type_fichier,
                act_date=parse_georisques_date(raw_doc.get("dateFichier")),
                canonical_url=canonical_url,
                source_kind="document_hors_inspection",
            )
        )

    for raw_insp in site.get("inspections") or []:
        if not isinstance(raw_insp, dict):
            continue
        file_info = raw_insp.get("fichierInspection")
        if not isinstance(file_info, dict):
            continue
        raw_url = file_info.get("urlFichier")
        ident = str(file_info.get("identifiantFichier") or "").strip()
        if not raw_url or not ident:
            continue
        try:
            canonical_url = validate_georisques_pdf_url(str(raw_url))
        except PdfValidationError:
            continue
        if canonical_url in seen_urls:
            continue
        seen_urls.add(canonical_url)

        type_fichier = str(file_info.get("typeFichier") or "Rapport d'inspection").strip()
        act_date = parse_georisques_date(
            file_info.get("dateFichier") or raw_insp.get("dateInspection")
        )
        docs.append(
            SiteDocumentRef(
                identifiant=ident,
                kind="inspection",
                act_type="INSPECTION_REPORT",
                type_fichier=type_fichier,
                act_date=act_date,
                canonical_url=canonical_url,
                source_kind="inspection",
            )
        )

    return docs


def _extract_year(act_date: str | None) -> int | None:
    """Parse 4-digit year from an ISO act_date string."""
    if not act_date:
        return None
    match = _YEAR_RE.match(act_date)
    if not match:
        return None
    year = int(match.group(1))
    return year if 1990 <= year <= 2099 else None


def should_mirror_document(
    doc: SiteDocumentRef,
    *,
    scope: MirrorScope = "s1",
    site_has_recent_enforcement: bool,
    site_is_watched: bool = False,
    min_inspection_year: int = 2025,
    min_enforcement_year: int = DEFAULT_MIN_ENFORCEMENT_YEAR,
) -> bool:
    """Decide whether ``doc`` should be downloaded and mirrored in GCS under ``scope``.

    - **Scope S1 (Canary default):** Enforcement acts dated ``>= min_enforcement_year``
      plus recent DREAL inspection reports on sites with recent enforcement or active
      watchlist monitoring.
    - **Scope S2 (Extended):** Enforcement acts dated ``>= min_enforcement_year`` plus
      all recent DREAL inspection reports.
    - Operating decrees (APA/APE/APC/SUP) and ignored docs are never mirrored as
      PDFs in v1 (HTML-first in v2 via Arrêtify).

    Args:
        doc: Classified Géorisques document reference.
        scope: Mirroring scope (``"s1"`` or ``"s2"``).
        site_has_recent_enforcement: True if the parent site has an enforcement
            act dated ``>= min_enforcement_year``.
        site_is_watched: True if a tenant actively watches this site.
        min_inspection_year: Earliest inspection year eligible for mirroring.
        min_enforcement_year: Earliest enforcement year eligible for mirroring.

    Returns:
        True when the PDF should be mirrored in GCS.
    """
    year = _extract_year(doc.act_date)
    if doc.kind in ENFORCEMENT_KINDS:
        return year is not None and year >= min_enforcement_year
    if doc.kind != "inspection":
        return False

    if year is None or year < min_inspection_year:
        return False
    if scope == "s2":
        return True
    return site_has_recent_enforcement or site_is_watched


def should_ocr_document(
    doc: SiteDocumentRef,
    *,
    ocr_scope: OcrScope = "enforcement-only",
) -> bool:
    """Decide whether a mirrored document qualifies for Gemini Helium OCR.

    Args:
        doc: Classified Géorisques document reference.
        ocr_scope: ``"enforcement-only"`` (Option A: APMD, lifting, sanction,
            urgence, conservatoire) or ``"s1-full"`` (adds DREAL inspections).

    Returns:
        True when the document should be sent through Gemini Helium OCR.
    """
    if doc.kind in ENFORCEMENT_KINDS:
        return True
    return ocr_scope == "s1-full" and doc.kind == "inspection"


def build_gcs_pdf_object_path(
    kind: DocumentKind,
    act_date: str | None,
    canonical_url: str,
) -> str:
    """Build the canonical immutable GCS mirror key for an official PDF.

    Args:
        kind: Classified VigilSite ``DocumentKind``.
        act_date: Optional ISO ``YYYY-MM-DD`` act date.
        canonical_url: Validated canonical Géorisques HTTPS URL.

    Returns:
        Canonical GCS object path matching ``PDF_GCS_OBJECT_PATTERN``.
    """
    validated_url = validate_georisques_pdf_url(canonical_url)
    year = _extract_year(act_date)
    year_str = f"{year:04d}" if year is not None else "0000"
    url_sha256 = hashlib.sha256(validated_url.encode("utf-8")).hexdigest()
    path = f"pdfs/{kind}/{year_str}/{url_sha256}.pdf"
    if not PDF_GCS_OBJECT_PATTERN.fullmatch(path):
        raise PdfValidationError(f"Generated GCS path failed strict allowlist: {path!r}.")
    return path


class GcsPdfMirror:
    """Idempotent private GCS archiver for official Géorisques PDFs."""

    def __init__(
        self,
        bucket_name: str,
        *,
        storage_client: Any | None = None,
    ) -> None:
        """Initialize the private GCS PDF mirror.

        Args:
            bucket_name: Target private GCS bucket (e.g. ``vigilsite-lakehouse``).
            storage_client: Optional injected ``google.cloud.storage.Client``.
        """
        self._bucket_name = bucket_name
        self._client = storage_client if storage_client is not None else gcs_storage.Client()

    def ensure_mirrored(
        self,
        source_url: str,
        *,
        kind: DocumentKind,
        act_date: str | None,
        pdf_bytes_provider: Callable[[], bytes],
        dry_run: bool = False,
    ) -> MirrorResult:
        """Ensure an official PDF exists in private GCS, uploading only when absent.

        Checks ``blob.exists()`` BEFORE calling ``pdf_bytes_provider`` so already
        archived PDFs never trigger redundant Géorisques downloads or GCS writes.

        Args:
            source_url: Official Géorisques PDF URL.
            kind: Classified VigilSite document kind.
            act_date: Optional ISO date string for year partitioning.
            pdf_bytes_provider: Lazy zero-arg callable returning raw PDF bytes.
            dry_run: When True, checks existence without downloading or uploading.

        Returns:
            ``MirrorResult`` describing the canonical ``doc_id`` and GCS path.

        Raises:
            PdfValidationError: If the URL or provided bytes fail validation.
        """
        canonical_url = validate_georisques_pdf_url(source_url)
        gcs_object = build_gcs_pdf_object_path(kind, act_date, canonical_url)
        doc_id = compute_pdf_doc_id(canonical_url)

        blob = self._client.bucket(self._bucket_name).blob(gcs_object)
        if blob.exists():
            return MirrorResult(
                doc_id=doc_id,
                gcs_object=gcs_object,
                status="already_mirrored",
            )

        if dry_run:
            return MirrorResult(
                doc_id=doc_id,
                gcs_object=gcs_object,
                status="dry_run",
            )

        pdf_bytes = pdf_bytes_provider()
        if not pdf_bytes.startswith(PDF_MAGIC_BYTES):
            raise PdfValidationError("Refused to upload non-%PDF- payload to GCS mirror.")
        if len(pdf_bytes) > MAX_PDF_DOWNLOAD_BYTES:
            raise PdfValidationError(
                f"Refused to upload oversized PDF ({len(pdf_bytes)} > {MAX_PDF_DOWNLOAD_BYTES})."
            )

        content_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
        blob.metadata = {
            "source_url": canonical_url,
            "source_attribution": DEFAULT_SOURCE_ATTRIBUTION,
            "doc_kind": kind,
            "content_sha256": content_sha256,
        }
        blob.upload_from_string(pdf_bytes, content_type="application/pdf")
        return MirrorResult(
            doc_id=doc_id,
            gcs_object=gcs_object,
            status="uploaded",
            size_bytes=len(pdf_bytes),
            content_sha256=content_sha256,
        )
