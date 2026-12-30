"""Paid-only two-step batch CSV SIRET import API routes.

Security guarantees:
- Strictly authenticated and restricted to paid workspaces (403 on Free).
- Enforces same-origin + session-bound CSRF token verification.
- Enforces ``512 KiB`` payload size limit BEFORE reading oversized request
  bodies (via ``Content-Length`` header inspection) AND via bounded streaming
  chunk reads, returning HTTP ``413 Payload Too Large`` on excess.
- Never writes uploaded files to disk and never triggers live OCR.
"""

from __future__ import annotations

from typing import Annotated, Final

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.datastructures import UploadFile

from vigilsite.domain.models import AuthenticatedContext
from vigilsite.exceptions import ForbiddenError, ValidationError
from vigilsite.security.csrf import verify_csrf_token, verify_same_origin
from vigilsite.services.csv_import_service import (
    MAX_CSV_BYTES,
    MAX_CSV_ROWS,
    MAX_DIAGNOSTIC_CSV_BYTES,
)
from vigilsite.web.dependencies import (
    enforce_api_rate_limit,
    get_csv_import_service,
    get_services,
    require_authenticated_member,
)

router = APIRouter(prefix="/api/csv", tags=["csv"])

# Allow modest multipart boundary/field overhead above the CSV file caps
# while still rejecting multi-megabyte DoS uploads before parsing the body.
_MULTIPART_ENVELOPE_OVERHEAD_BYTES: Final[int] = 32 * 1024
MAX_PREVIEW_REQUEST_BYTES: Final[int] = MAX_CSV_BYTES + _MULTIPART_ENVELOPE_OVERHEAD_BYTES
MAX_DIAGNOSTIC_REQUEST_BYTES: Final[int] = (
    MAX_DIAGNOSTIC_CSV_BYTES + _MULTIPART_ENVELOPE_OVERHEAD_BYTES
)
_READ_CHUNK_BYTES: Final[int] = 65_536


class CsvConfirmPayload(BaseModel):
    """Strict JSON request payload for step 2 of batch CSV import."""

    model_config = ConfigDict(extra="forbid")

    site_ids: list[str] = Field(min_length=1, max_length=MAX_CSV_ROWS)


def _check_content_length_cap(
    request: Request,
    *,
    max_request_bytes: int = MAX_PREVIEW_REQUEST_BYTES,
    max_label: str = "512 Ko",
) -> None:
    """Reject oversized bodies via ``Content-Length`` before streaming reads."""
    raw_len = request.headers.get("content-length")
    if raw_len is None:
        return
    try:
        declared_length = int(raw_len.strip())
    except ValueError as exc:
        raise ValidationError("En-tête Content-Length invalide.") from exc
    if declared_length < 0:
        raise ValidationError("En-tête Content-Length invalide.")
    if declared_length > max_request_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Fichier trop volumineux (limite maximale : {max_label}).",
        )


async def _read_bounded_upload(
    upload: UploadFile,
    *,
    max_bytes: int = MAX_CSV_BYTES,
    max_label: str = "512 Ko",
) -> bytes:
    """Read an uploaded file in bounded chunks, rejecting > ``max_bytes`` with 413."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(_READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Fichier trop volumineux (limite maximale : {max_label}).",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/preview")
async def post_csv_preview(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> JSONResponse:
    """Preview a batch SIRET CSV/TXT upload or pasted list in memory (paid only)."""
    services = get_services(request)
    enforce_api_rate_limit(
        request,
        scope="api:csv_preview",
        subject=ctx.user.user_id,
        limit=30,
        window_seconds=60,
    )

    verify_same_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
        services.settings.normalized_app_base_url,
    )

    # Verify header CSRF token up front when present (before touching body).
    header_csrf = request.headers.get("x-csrf-token")
    if header_csrf is not None:
        verify_csrf_token(
            header_csrf,
            ctx.session.csrf_secret,
            services.settings.csrf_secret,
        )

    # Reject Free workspaces and oversized requests before parsing multipart body.
    if not ctx.workspace.is_paid:
        raise ForbiddenError("L'import CSV en lot est réservé aux espaces payants.")
    _check_content_length_cap(request)

    form = await request.form(
        max_files=1,
        max_fields=10,
        max_part_size=MAX_CSV_BYTES,
    )

    if header_csrf is None:
        raw_csrf = form.get("csrf_token")
        form_csrf = raw_csrf if isinstance(raw_csrf, str) else None
        verify_csrf_token(
            form_csrf,
            ctx.session.csrf_secret,
            services.settings.csrf_secret,
        )

    csv_service = get_csv_import_service(request)
    file_item = form.get("file")
    if isinstance(file_item, UploadFile):
        raw_bytes = await _read_bounded_upload(file_item)
        report = csv_service.preview_upload(
            ctx,
            filename=file_item.filename or "",
            raw_bytes=raw_bytes,
        )
        return JSONResponse(report.model_dump(mode="json"))

    raw_text_item = form.get("raw_text")
    if isinstance(raw_text_item, str):
        if len(raw_text_item.encode("utf-8")) > MAX_CSV_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Contenu trop volumineux (limite maximale : 512 Ko).",
            )
        filename_item = form.get("filename")
        filename = (
            filename_item.strip()
            if isinstance(filename_item, str) and filename_item.strip()
            else "saisie_siret.csv"
        )
        report = csv_service.preview_text(ctx, text=raw_text_item, filename=filename)
        return JSONResponse(report.model_dump(mode="json"))

    raise ValidationError("Fournissez un fichier CSV/TXT ou une liste de SIRET.")


@router.post("/confirm")
async def post_csv_confirm(
    request: Request,
    payload: CsvConfirmPayload,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> JSONResponse:
    """Atomically add pre-validated ICPE sites from step 2 of batch CSV import."""
    services = get_services(request)
    enforce_api_rate_limit(
        request,
        scope="api:csv_confirm",
        subject=ctx.user.user_id,
        limit=30,
        window_seconds=60,
    )

    verify_same_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
        services.settings.normalized_app_base_url,
    )
    verify_csrf_token(
        request.headers.get("x-csrf-token"),
        ctx.session.csrf_secret,
        services.settings.csrf_secret,
    )

    if not ctx.workspace.is_paid:
        raise ForbiddenError("L'import CSV en lot est réservé aux espaces payants.")

    csv_service = get_csv_import_service(request)
    added_entries, total_watched = csv_service.confirm_import(ctx, site_ids=payload.site_ids)
    services.telemetry_service.record(
        event_name="site_added",
        route_template="/api/csv/confirm",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="csv_batch",
        count=len(added_entries),
    )
    return JSONResponse(
        {
            "added_count": len(added_entries),
            "total_watched": total_watched,
            "siret_limit": ctx.workspace.siret_limit,
        }
    )


@router.post("/diagnostic")
async def post_csv_diagnostic(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> JSONResponse:
    """Run a read-only aggregate CSV diagnostic (accessible to Free & paid spaces).

    Strictly memory-only (``<= 2 MiB``, ``<= 5 000`` rows), zero persistence,
    zero per-row site details, k-anonymity guard (``k >= 10`` matched sites
    before exposing aggregate risk counts), and ``5 / 24h`` per-workspace cap.
    """
    services = get_services(request)

    verify_same_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
        services.settings.normalized_app_base_url,
    )

    header_csrf = request.headers.get("x-csrf-token")
    if header_csrf is not None:
        verify_csrf_token(
            header_csrf,
            ctx.session.csrf_secret,
            services.settings.csrf_secret,
        )

    _check_content_length_cap(
        request,
        max_request_bytes=MAX_DIAGNOSTIC_REQUEST_BYTES,
        max_label="2 Mo",
    )

    form = await request.form(
        max_files=1,
        max_fields=10,
        max_part_size=MAX_DIAGNOSTIC_CSV_BYTES,
    )

    if header_csrf is None:
        raw_csrf = form.get("csrf_token")
        form_csrf = raw_csrf if isinstance(raw_csrf, str) else None
        verify_csrf_token(
            form_csrf,
            ctx.session.csrf_secret,
            services.settings.csrf_secret,
        )

    enforce_api_rate_limit(
        request,
        scope="api:csv_diagnostic",
        subject=ctx.workspace.workspace_id,
        limit=5,
        window_seconds=86_400,
    )

    csv_service = get_csv_import_service(request)
    raw_label = form.get("label")
    label = raw_label if isinstance(raw_label, str) else None

    file_item = form.get("file")
    if isinstance(file_item, UploadFile):
        raw_bytes = await _read_bounded_upload(
            file_item,
            max_bytes=MAX_DIAGNOSTIC_CSV_BYTES,
            max_label="2 Mo",
        )
        report = csv_service.diagnostic_free_upload(
            ctx,
            filename=file_item.filename or "",
            raw_bytes=raw_bytes,
            label=label,
        )
        services.telemetry_service.record(
            event_name="diagnostic_completed",
            route_template="/api/csv/diagnostic",
            workspace_id=ctx.workspace.workspace_id,
            tier=ctx.workspace.tier,
            is_founder=ctx.is_founder_admin,
            count=report.total_rows,
        )
        return JSONResponse(report.model_dump(mode="json"))

    raw_text_item = form.get("raw_text")
    if isinstance(raw_text_item, str):
        if len(raw_text_item.encode("utf-8")) > MAX_DIAGNOSTIC_CSV_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Contenu trop volumineux (limite maximale : 2 Mo).",
            )
        filename_item = form.get("filename")
        filename = (
            filename_item.strip()
            if isinstance(filename_item, str) and filename_item.strip()
            else "diagnostic_siret.csv"
        )
        report = csv_service.diagnostic_free_text(
            ctx,
            text=raw_text_item,
            filename=filename,
            label=label,
        )
        services.telemetry_service.record(
            event_name="diagnostic_completed",
            route_template="/api/csv/diagnostic",
            workspace_id=ctx.workspace.workspace_id,
            tier=ctx.workspace.tier,
            is_founder=ctx.is_founder_admin,
            count=report.total_rows,
        )
        return JSONResponse(report.model_dump(mode="json"))

    raise ValidationError("Fournissez un fichier CSV/TXT ou une liste de SIRET.")
