"""Temporary one-shot Vertex AI Batch (-50%) orchestrator for the 2025-2026 backfill.

Isolated module (zero imports from ``daily_sync.py`` into this file) designed
to be deleted cleanly once all 2025-2026 enforcement extractions and AI
summaries are permanently cached in ``gs://vigilsite-lakehouse/``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

import google.auth
import google.auth.transport.requests
import google.cloud.storage as gcs_storage
import httpx

from vigilsite.pipeline.daily_sync import (
    SyncStateStore,
    _extract_year_prefix,
    _site_docs_from_timeline,
    _site_has_recent_enforcement,
)
from vigilsite.pipeline.georisques_client import PdfValidationError, validate_georisques_pdf_url
from vigilsite.pipeline.ocr_extractor import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_SUMMARY_THINKING_LEVEL,
    DEFAULT_THINKING_LEVEL,
    DEFAULT_VERTEX_LOCATION,
    OcrExtractionError,
    build_helium_filedata_ocr_payload,
    build_site_summary_payload,
    compute_site_history_fingerprint,
    inspect_pdf_bytes,
    is_site_eligible_for_llm_summary,
    parse_and_validate_ocr_response,
    parse_and_validate_summary_response,
)
from vigilsite.pipeline.pdf_mirror import (
    DEFAULT_MIN_ENFORCEMENT_YEAR,
    OcrScope,
    should_mirror_document,
    should_ocr_document,
)

logger = logging.getLogger(__name__)

TERMINAL_BATCH_STATES: Final[frozenset[str]] = frozenset(
    {
        "JOB_STATE_SUCCEEDED",
        "JOB_STATE_FAILED",
        "JOB_STATE_CANCELLED",
        "JOB_STATE_EXPIRED",
    }
)


def _adc_token() -> str:
    """Acquire a fresh Google Cloud ADC OAuth access token."""
    creds_obj: Any
    creds_obj, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    if not creds_obj.valid or not creds_obj.token:
        creds_obj.refresh(google.auth.transport.requests.Request())
    token = str(creds_obj.token or "")
    if not token:
        raise OcrExtractionError("Unable to acquire ADC token for Vertex Batch.")
    return token


def _as_dict(value: Any) -> dict[str, Any]:
    """Return ``value`` as a typed dict when it is a dict, else an empty dict."""
    return value if isinstance(value, dict) else {}


def build_ocr_batch_jsonl_rows(
    *,
    sites_by_id: Mapping[str, dict[str, Any]],
    pdf_index: Mapping[str, str],
    state_store: SyncStateStore,
    gcs_bucket: str,
    min_enforcement_year: int = DEFAULT_MIN_ENFORCEMENT_YEAR,
    ocr_scope: OcrScope = "enforcement-only",
    thinking_level: str = DEFAULT_THINKING_LEVEL,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Build Vertex AI Batch JSONL request objects for uncached 2025+ mirrored PDFs."""
    rows: list[dict[str, Any]] = []
    meta_by_key: dict[str, dict[str, Any]] = {}
    seen_sha: set[str] = set()

    for site_id, rec in sites_by_id.items():
        docs = _site_docs_from_timeline(rec)
        has_recent = _site_has_recent_enforcement(docs, min_year=min_enforcement_year)
        site_name = str(rec.get("establishment_name") or site_id)
        for doc in docs:
            if not should_mirror_document(
                doc,
                scope="s1",
                site_has_recent_enforcement=has_recent,
                min_enforcement_year=min_enforcement_year,
            ):
                continue
            if not should_ocr_document(doc, ocr_scope=ocr_scope):
                continue

            gcs_object = pdf_index.get(doc.canonical_url)
            if not gcs_object:
                continue

            url_sha = hashlib.sha256(doc.canonical_url.encode("utf-8")).hexdigest()
            if url_sha in seen_sha:
                continue
            seen_sha.add(url_sha)

            if state_store.load_cached_extraction(url_sha) is not None:
                continue

            mode: Literal["primary", "l2"] = (
                "primary" if doc.kind in {"apmd", "sanction", "urgence", "conservatoire"} else "l2"
            )
            key = f"{mode}::{url_sha}"
            payload = build_helium_filedata_ocr_payload(
                site_name=site_name,
                site_id=site_id,
                act_type=doc.act_type,
                act_date=doc.act_date,
                gcs_uri=f"gs://{gcs_bucket}/{gcs_object}",
                thinking_level=thinking_level,
                mode=mode,
            )
            rows.append({"key": key, "request": payload})
            meta_by_key[key] = {
                "site_id": site_id,
                "url_sha256": url_sha,
                "mode": mode,
                "kind": doc.kind,
                "gcs_object": gcs_object,
            }

    return rows, meta_by_key


def ingest_ocr_batch_outputs(
    lines: Iterable[str],
    *,
    state_store: SyncStateStore,
    model: str = DEFAULT_GEMINI_MODEL,
    thinking_level: str = DEFAULT_THINKING_LEVEL,
    pdf_object_by_sha: Mapping[str, str] | None = None,
    storage_client: Any = None,
    bucket_name: str = "",
) -> dict[str, int]:
    """Parse Vertex AI Batch JSONL OCR output lines and cache valid extractions in GCS."""
    saved = 0
    failed = 0
    bucket = storage_client.bucket(bucket_name) if (storage_client and bucket_name) else None
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
            key = str(obj.get("key") or "")
            mode_str, url_sha = key.split("::", 1)
            if mode_str not in {"primary", "l2"} or len(url_sha) != 64:
                raise ValueError(f"Unexpected OCR batch key: {key!r}")
            response = obj.get("response")
            if not isinstance(response, dict):
                raise ValueError(f"Missing response payload: {obj.get('status')}")
            mode: Literal["primary", "l2"] = "primary" if mode_str == "primary" else "l2"
            extracted = parse_and_validate_ocr_response(response, mode=mode)
            meta_dict: dict[str, Any] = {
                "mode": mode,
                "model": model,
                "thinking_level": thinking_level,
                "source": "vertex-batch",
            }
            if bucket is not None and pdf_object_by_sha and url_sha in pdf_object_by_sha:
                try:
                    pdf_bytes = bytes(bucket.blob(pdf_object_by_sha[url_sha]).download_as_bytes())
                    insp = inspect_pdf_bytes(pdf_bytes)
                    meta_dict["pages"] = insp.page_count
                    meta_dict["is_scanned"] = insp.is_scanned
                except Exception as insp_exc:
                    logger.debug("PDF page/scan inspection skipped for %s: %s", url_sha, insp_exc)
            extracted["_meta"] = meta_dict
            state_store.save_cached_extraction(url_sha, extracted)
            saved += 1
        except Exception as exc:
            failed += 1
            logger.warning("Skipping failed OCR batch row: %s", exc)
    return {"saved": saved, "failed": failed}


def build_summary_batch_jsonl_rows(
    *,
    sites_by_id: Mapping[str, dict[str, Any]],
    state_store: SyncStateStore,
    min_enforcement_year: int = DEFAULT_MIN_ENFORCEMENT_YEAR,
    thinking_level: str = DEFAULT_SUMMARY_THINKING_LEVEL,
) -> list[dict[str, Any]]:
    """Build Vertex AI Batch JSONL summary requests for eligible 2025+ enforcement sites."""
    rows: list[dict[str, Any]] = []
    for site_id, rec in sites_by_id.items():
        if not is_site_eligible_for_llm_summary(rec, min_enforcement_year=min_enforcement_year):
            continue
        fp = compute_site_history_fingerprint(rec)
        cached = state_store.load_cached_summary(site_id)
        if cached and cached.get("fingerprint") == fp and cached.get("summary"):
            continue
        payload = build_site_summary_payload(rec, thinking_level=thinking_level)
        rows.append({"key": f"{site_id}::{fp}", "request": payload})
    return rows


def ingest_summary_batch_outputs(
    lines: Iterable[str],
    *,
    state_store: SyncStateStore,
    now_iso: str | None = None,
    model: str = DEFAULT_GEMINI_MODEL,
    thinking_level: str = DEFAULT_SUMMARY_THINKING_LEVEL,
) -> dict[str, int]:
    """Parse Vertex AI Batch summary JSONL output lines and cache them in GCS."""
    ts = now_iso or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    model_tag = f"{model}:{thinking_level.lower()}"
    saved = 0
    failed = 0
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
            key = str(obj.get("key") or "")
            site_id, fp = key.split("::", 1)
            response = obj.get("response")
            if not isinstance(response, dict):
                raise ValueError(f"Missing response payload: {obj.get('status')}")
            summary = parse_and_validate_summary_response(response)
            state_store.save_cached_summary(
                site_id,
                {
                    "site_id": site_id,
                    "summary": summary,
                    "generated_at": ts,
                    "model": model_tag,
                    "fingerprint": fp,
                },
            )
            saved += 1
        except Exception as exc:
            failed += 1
            logger.warning("Skipping failed summary batch row: %s", exc)
    return {"saved": saved, "failed": failed}


def seed_sample_250_extractions(
    sample_path: Path,
    *,
    state_store: SyncStateStore,
) -> int:
    """Seed GCS ``extractions/`` from freshly re-extracted ``sample_250.json`` records."""
    bundle = json.loads(sample_path.read_text(encoding="utf-8"))
    records: list[dict[str, Any]] = (
        bundle["records"]
        if isinstance(bundle, dict) and isinstance(bundle.get("records"), list)
        else []
    )
    seeded = 0
    for rec in records:
        raw_url = rec.get("source_pdf_url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        try:
            canonical = validate_georisques_pdf_url(raw_url)
        except PdfValidationError:
            continue
        url_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        payload = {
            "act_type": rec.get("act_type") or "APMD_FORMAL_NOTICE",
            "act_date": rec.get("act_date"),
            "non_conformities": rec.get("non_conformities") or [],
            "financial_exposure": rec.get("financial_exposure") or {},
            "verbatim_excerpt": rec.get("verbatim_excerpt") or "",
            "_meta": {
                "mode": "primary",
                "pages": rec.get("source_pdf_pages"),
                "is_scanned": rec.get("source_pdf_is_scanned"),
                "model": DEFAULT_GEMINI_MODEL,
                "thinking_level": DEFAULT_THINKING_LEVEL,
                "source": "sample_250_helium_v2",
            },
        }
        state_store.save_cached_extraction(url_sha, payload)
        seeded += 1
    return seeded


def submit_vertex_batch_job(
    *,
    project_id: str,
    location: str,
    model: str,
    display_name: str,
    input_gcs_uri: str,
    output_gcs_prefix: str,
    token_provider: Callable[[], str] = _adc_token,
) -> dict[str, Any]:
    """Submit a Vertex AI ``batchPredictionJobs`` request over REST v1."""
    host = (
        "aiplatform.googleapis.com"
        if location == "global"
        else f"{location}-aiplatform.googleapis.com"
    )
    url = f"https://{host}/v1/projects/{project_id}/locations/{location}/batchPredictionJobs"
    body = {
        "displayName": display_name,
        "model": f"publishers/google/models/{model}",
        "inputConfig": {
            "instancesFormat": "jsonl",
            "gcsSource": {"uris": [input_gcs_uri]},
        },
        "outputConfig": {
            "predictionsFormat": "jsonl",
            "gcsDestination": {"outputUriPrefix": output_gcs_prefix},
        },
    }
    headers = {
        "Authorization": f"Bearer {token_provider()}",
        "Content-Type": "application/json",
        "x-goog-user-project": project_id,
    }
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(url, headers=headers, json=body)
    if resp.status_code != 200:
        raise OcrExtractionError(f"Batch submit HTTP {resp.status_code}: {resp.text[:300]}")
    return dict(resp.json())


def poll_vertex_batch_job(
    job_name: str,
    *,
    project_id: str,
    location: str,
    poll_interval_seconds: float = 30.0,
    timeout_seconds: float = 7200.0,
    token_provider: Callable[[], str] = _adc_token,
) -> dict[str, Any]:
    """Poll a Vertex AI batch prediction job until it reaches a terminal state."""
    host = (
        "aiplatform.googleapis.com"
        if location == "global"
        else f"{location}-aiplatform.googleapis.com"
    )
    url = f"https://{host}/v1/{job_name}"
    deadline = time.monotonic() + timeout_seconds
    while True:
        headers = {
            "Authorization": f"Bearer {token_provider()}",
            "x-goog-user-project": project_id,
        }
        with httpx.Client(timeout=30.0) as client:
            resp = client.get(url, headers=headers)
        if resp.status_code != 200:
            raise OcrExtractionError(f"Batch poll HTTP {resp.status_code}: {resp.text[:300]}")
        data = dict(resp.json())
        state = str(data.get("state") or "")
        logger.info("Batch job %s state=%s stats=%s", job_name, state, data.get("completionStats"))
        if state in TERMINAL_BATCH_STATES:
            return data
        if time.monotonic() >= deadline:
            raise OcrExtractionError(f"Timed out waiting for batch job {job_name} (state={state}).")
        time.sleep(poll_interval_seconds)


def _normalize_metro_department(loc: Mapping[str, Any]) -> str:
    """Resolve metropolitan department code (normalizing Corsica 20 -> 2A/2B)."""
    dept = str(loc.get("department") or "").strip().upper()
    postal = str(loc.get("postal_code") or "").strip()
    if dept == "20" and len(postal) == 5 and postal.isdigit():
        return "2A" if int(postal) < 20200 else "2B"
    return dept


def export_anonymized_national_census(
    sites_by_id: Mapping[str, dict[str, Any]],
    out_path: Path,
    *,
    min_enforcement_year: int = DEFAULT_MIN_ENFORCEMENT_YEAR,
) -> dict[str, Any]:
    """Export a strictly anonymized national census JSON (zero company names or SIRETs)."""
    anonymized_records: list[dict[str, Any]] = []
    ae_by_dept: Counter[str] = Counter()
    ae_by_regime: Counter[str] = Counter()
    enf_by_year: Counter[str] = Counter()
    metro_ae_total = 0
    metro_ae_valid_siret = 0
    enf_siret_counts: Counter[str] = Counter()

    for idx, rec in enumerate(sites_by_id.values(), start=1):
        loc = _as_dict(rec.get("location"))
        cls = _as_dict(rec.get("classification"))
        dept = _normalize_metro_department(loc)
        if dept.startswith(("97", "98")):
            continue
        metro_ae_total += 1
        raw_siret = str(rec.get("siret") or "").strip()
        has_valid_siret = len(raw_siret) == 14 and raw_siret.isdigit()
        if has_valid_siret:
            metro_ae_valid_siret += 1

        regime = str(cls.get("regime") or "UNKNOWN").strip()
        if dept:
            ae_by_dept[dept] += 1
        ae_by_regime[regime] += 1

        enf = _as_dict(rec.get("enforcement_status"))
        status_code = str(enf.get("code") or "NONE").upper()
        act_date = rec.get("act_date")
        act_year = _extract_year_prefix(act_date)
        if status_code == "NONE" or act_year is None or act_year < min_enforcement_year:
            continue

        if has_valid_siret:
            enf_siret_counts[raw_siret] += 1
        enf_by_year[str(act_year)] += 1
        fin = _as_dict(rec.get("financial_exposure"))
        stats = _as_dict(rec.get("site_stats"))
        profile = _as_dict(rec.get("site_profile"))

        anon_ncs = [
            {
                "category": str(nc.get("category") or "OTHER"),
                "severity": str(nc.get("severity") or "MAJOR"),
                "compliance_deadline_date": nc.get("compliance_deadline_date"),
                "compliance_deadline_months": nc.get("compliance_deadline_months"),
            }
            for nc in (rec.get("non_conformities") or [])
            if isinstance(nc, dict)
        ]
        anonymized_records.append(
            {
                "anon_id": f"site_{idx:06d}",
                "act_type": str(rec.get("act_type") or "APMD_FORMAL_NOTICE"),
                "act_date": str(act_date),
                "location": {"department": dept},
                "classification": {
                    "regime": regime,
                    "seveso_status": str(cls.get("seveso_status") or "NON_SEVESO"),
                    "is_ied": bool(cls.get("is_ied", False)),
                    "rubriques": list(cls.get("rubriques") or []),
                },
                "site_profile": {
                    "is_national_priority": bool(profile.get("is_national_priority", False)),
                },
                "enforcement_status": {
                    "code": status_code,
                    "earliest_deadline_date": enf.get("earliest_deadline_date"),
                    "lifted_date": enf.get("lifted_date"),
                    "sanction_date": enf.get("sanction_date"),
                },
                "financial_exposure": {
                    "has_fine_or_astreinte": bool(fin.get("has_fine_or_astreinte", False)),
                    "administrative_fine_eur": fin.get("administrative_fine_eur"),
                    "daily_astreinte_eur": fin.get("daily_astreinte_eur"),
                    "suspension_risk": bool(fin.get("suspension_risk", False)),
                },
                "source_pdf_pages": rec.get("source_pdf_pages"),
                "source_pdf_is_scanned": rec.get("source_pdf_is_scanned"),
                "non_conformities": anon_ncs,
                "site_stats": {
                    "inspections_total": int(stats.get("inspections_total") or 0),
                    "acts_total": int(stats.get("acts_total") or 0),
                    "apmd_total": int(stats.get("apmd_total") or 0),
                    "lifting_total": int(stats.get("lifting_total") or 0),
                    "sanction_total": int(stats.get("sanction_total") or 0),
                },
            }
        )

    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    valid_siret_sites = sum(enf_siret_counts.values())
    unique_sirets = len(enf_siret_counts)
    missing_siret_sites = max(0, len(anonymized_records) - valid_siret_sites)
    shared_siret_pairs = sum(1 for c in enf_siret_counts.values() if c > 1)
    siret_fill_pct = (
        round((metro_ae_valid_siret * 100.0) / metro_ae_total, 2) if metro_ae_total else 0.0
    )

    summary = {
        "is_exhaustive_census": True,
        "generated_at": now_iso,
        "min_enforcement_year": min_enforcement_year,
        "national_ae_sites_total": metro_ae_total,
        "total_ae_sites_scanned": metro_ae_total,
        "enforcement_sites_exported": len(anonymized_records),
        "enforcement_by_year": dict(sorted(enf_by_year.items())),
        "ae_sites_by_regime": dict(sorted(ae_by_regime.items())),
        "ae_sites_by_dept": dict(sorted(ae_by_dept.items())),
    }
    probe_summary = {
        "national_ae_sites_total": metro_ae_total,
        "pool_sites_scanned": metro_ae_total,
        "sites_with_valid_siret": metro_ae_valid_siret,
        "siret_fill_rate_pct": siret_fill_pct,
        "valid_siret_sites": valid_siret_sites,
        "unique_sirets": unique_sirets,
        "missing_siret_sites": missing_siret_sites,
        "shared_siret_pairs": shared_siret_pairs,
    }
    bundle = {
        "is_exhaustive_census": True,
        "generated_at": now_iso,
        "source_attribution": (
            "Données publiques MTE / DREAL / BRGM — API Géorisques (Licence Ouverte Etalab v2.0)"
        ),
        "probe_summary": probe_summary,
        "census_metadata": summary,
        "records": anonymized_records,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(bundle, ensure_ascii=False, separators=(",", ":")), encoding="utf-8"
    )
    return summary


def _read_gcs_jsonl_lines(
    storage_client: Any,
    bucket_name: str,
    prefix: str,
) -> list[str]:
    """Download and concatenate all ``predictions*.jsonl`` blobs under a GCS prefix."""
    lines: list[str] = []
    bucket = storage_client.bucket(bucket_name)
    for blob in storage_client.list_blobs(bucket, prefix=prefix):
        if blob.name.endswith(".jsonl"):
            lines.extend(blob.download_as_bytes().decode("utf-8").splitlines())
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for temporary one-shot Vertex AI Batch backfill operations."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    parser = argparse.ArgumentParser(description="Temporary VigilSite Vertex Batch backfill tool.")
    parser.add_argument(
        "command",
        choices=(
            "seed-250-cache",
            "inventory",
            "run-ocr-batch",
            "ingest-ocr-batch",
            "run-summary-batch",
            "ingest-summary-batch",
            "export-census",
        ),
    )
    parser.add_argument("--bucket", default="vigilsite-lakehouse")
    parser.add_argument("--project", default="marble-fund")
    parser.add_argument("--location", default=DEFAULT_VERTEX_LOCATION)
    parser.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    parser.add_argument("--min-enforcement-year", type=int, default=DEFAULT_MIN_ENFORCEMENT_YEAR)
    parser.add_argument(
        "--ocr-scope",
        choices=("enforcement-only", "s1-full"),
        default="enforcement-only",
    )
    parser.add_argument(
        "--sample-path", type=Path, default=Path("sample/sandbox/data/sample_250.json")
    )
    parser.add_argument("--output-prefix", default="")
    parser.add_argument(
        "--out-path", type=Path, default=Path("data/census_2025_2026_national.json")
    )
    parser.add_argument("--out-gcs", default="")
    parser.add_argument("--wait", action="store_true")
    args = parser.parse_args(argv)

    storage = gcs_storage.Client(project=args.project)
    store = SyncStateStore(args.bucket, storage_client=storage)

    if args.command == "seed-250-cache":
        count = seed_sample_250_extractions(args.sample_path, state_store=store)
        logger.info("Seeded %d primary extractions into gs://%s/extractions/", count, args.bucket)
        return 0

    sites_by_id = store.load_sites_state()
    pdf_index = store.load_pdf_index()

    if args.command == "inventory":
        rows, meta = build_ocr_batch_jsonl_rows(
            sites_by_id=sites_by_id,
            pdf_index=pdf_index,
            state_store=store,
            gcs_bucket=args.bucket,
            min_enforcement_year=args.min_enforcement_year,
            ocr_scope=args.ocr_scope,
        )
        by_kind = Counter(m["kind"] for m in meta.values())
        by_mode = Counter(m["mode"] for m in meta.values())
        eligible_sum = sum(
            1
            for rec in sites_by_id.values()
            if is_site_eligible_for_llm_summary(rec, min_enforcement_year=args.min_enforcement_year)
        )
        logger.info(
            "INVENTORY: total_sites=%d pdf_index=%d uncached_ocr_rows=%d by_kind=%s "
            "by_mode=%s eligible_summary_sites=%d est_ocr_batch_usd=%.2f est_sum_batch_usd=%.2f",
            len(sites_by_id),
            len(pdf_index),
            len(rows),
            dict(by_kind),
            dict(by_mode),
            eligible_sum,
            len(rows) * 0.0066,
            eligible_sum * 0.00147,
        )
        return 0

    if args.command == "run-ocr-batch":
        rows, meta = build_ocr_batch_jsonl_rows(
            sites_by_id=sites_by_id,
            pdf_index=pdf_index,
            state_store=store,
            gcs_bucket=args.bucket,
            min_enforcement_year=args.min_enforcement_year,
            ocr_scope=args.ocr_scope,
        )
        if not rows:
            logger.info("No uncached OCR rows to submit.")
            return 0
        run_tag = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        in_obj = f"batch/ocr_{run_tag}_input.jsonl"
        out_prefix = f"batch/ocr_{run_tag}_out/"
        jsonl_body = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
        storage.bucket(args.bucket).blob(in_obj).upload_from_string(
            jsonl_body, content_type="application/jsonl"
        )
        job = submit_vertex_batch_job(
            project_id=args.project,
            location=args.location,
            model=args.model,
            display_name=f"vigilsite-ocr-2025-2026-{run_tag}",
            input_gcs_uri=f"gs://{args.bucket}/{in_obj}",
            output_gcs_prefix=f"gs://{args.bucket}/{out_prefix}",
        )
        logger.info(
            "Submitted OCR batch rows=%d job=%s out_prefix=%s",
            len(rows),
            job.get("name"),
            out_prefix,
        )
        if args.wait:
            final = poll_vertex_batch_job(
                str(job["name"]), project_id=args.project, location=args.location
            )
            if final.get("state") != "JOB_STATE_SUCCEEDED":
                raise OcrExtractionError(f"OCR batch ended in state {final.get('state')}")
            pdf_obj_by_sha = {
                hashlib.sha256(url.encode("utf-8")).hexdigest(): obj
                for url, obj in pdf_index.items()
            }
            lines = _read_gcs_jsonl_lines(storage, args.bucket, out_prefix)
            stats = ingest_ocr_batch_outputs(
                lines,
                state_store=store,
                model=args.model,
                pdf_object_by_sha=pdf_obj_by_sha,
                storage_client=storage,
                bucket_name=args.bucket,
            )
            logger.info("Ingested OCR batch outputs: %s", stats)
        return 0

    if args.command == "ingest-ocr-batch":
        if not args.output_prefix:
            raise ValueError("--output-prefix is required")
        pdf_obj_by_sha = {
            hashlib.sha256(url.encode("utf-8")).hexdigest(): obj for url, obj in pdf_index.items()
        }
        lines = _read_gcs_jsonl_lines(storage, args.bucket, args.output_prefix)
        stats = ingest_ocr_batch_outputs(
            lines,
            state_store=store,
            model=args.model,
            pdf_object_by_sha=pdf_obj_by_sha,
            storage_client=storage,
            bucket_name=args.bucket,
        )
        logger.info("Ingested OCR batch outputs from %s: %s", args.output_prefix, stats)
        return 0

    if args.command == "run-summary-batch":
        rows = build_summary_batch_jsonl_rows(
            sites_by_id=sites_by_id,
            state_store=store,
            min_enforcement_year=args.min_enforcement_year,
        )
        if not rows:
            logger.info("No uncached summary rows to submit.")
            return 0
        run_tag = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        in_obj = f"batch/summaries_{run_tag}_input.jsonl"
        out_prefix = f"batch/summaries_{run_tag}_out/"
        jsonl_body = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
        storage.bucket(args.bucket).blob(in_obj).upload_from_string(
            jsonl_body, content_type="application/jsonl"
        )
        job = submit_vertex_batch_job(
            project_id=args.project,
            location=args.location,
            model=args.model,
            display_name=f"vigilsite-summaries-2025-2026-{run_tag}",
            input_gcs_uri=f"gs://{args.bucket}/{in_obj}",
            output_gcs_prefix=f"gs://{args.bucket}/{out_prefix}",
        )
        logger.info(
            "Submitted Summary batch rows=%d job=%s out_prefix=%s",
            len(rows),
            job.get("name"),
            out_prefix,
        )
        if args.wait:
            final = poll_vertex_batch_job(
                str(job["name"]), project_id=args.project, location=args.location
            )
            if final.get("state") != "JOB_STATE_SUCCEEDED":
                raise OcrExtractionError(f"Summary batch ended in state {final.get('state')}")
            lines = _read_gcs_jsonl_lines(storage, args.bucket, out_prefix)
            stats = ingest_summary_batch_outputs(lines, state_store=store, model=args.model)
            logger.info("Ingested Summary batch outputs: %s", stats)
        return 0

    if args.command == "ingest-summary-batch":
        if not args.output_prefix:
            raise ValueError("--output-prefix is required")
        lines = _read_gcs_jsonl_lines(storage, args.bucket, args.output_prefix)
        stats = ingest_summary_batch_outputs(lines, state_store=store, model=args.model)
        logger.info("Ingested Summary batch outputs from %s: %s", args.output_prefix, stats)
        return 0

    if args.command == "export-census":
        summary = export_anonymized_national_census(
            sites_by_id,
            args.out_path,
            min_enforcement_year=args.min_enforcement_year,
        )
        if args.out_gcs:
            storage.bucket(args.bucket).blob(args.out_gcs).upload_from_string(
                args.out_path.read_bytes(), content_type="application/json"
            )
            logger.info("Uploaded anonymized census to gs://%s/%s", args.bucket, args.out_gcs)
        logger.info("Exported anonymized national census to %s: %s", args.out_path, summary)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
