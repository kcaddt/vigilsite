"""Command-line interface for VigilSite's automated weekly outbound engine.

Entrypoints:
- ``python -m vigilsite.outbound.cli run --input <catalog.sqlite[.gz]> ...``
- ``python -m vigilsite.outbound.cli seed-accounts --csv <path> ...``

Designed for zero-PII Git hygiene (Option 3A): curated corporate target accounts
are imported from a local gitignored CSV into Firestore (or in-memory dry-run)
without ever committing target lists or contact details to version control.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import logging
import re
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Final, Literal, cast

from pydantic import ValidationError as PydanticValidationError

from vigilsite.config import Settings
from vigilsite.exceptions import ValidationError, VigilSiteError
from vigilsite.outbound.enrichment import (
    MxAuditResult,
    audit_domain_mx_gateway,
    normalize_domain_name,
)
from vigilsite.outbound.models import (
    AccountArchetype,
    AccountStatus,
    MxGatewayType,
    OutboundAccount,
)
from vigilsite.outbound.service import OutboundService
from vigilsite.repositories.firestore_tenant import FirestoreTenantRepository
from vigilsite.repositories.interfaces import TenantRepository
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.outbound_repo import (
    FirestoreOutboundRepository,
    MemoryOutboundRepository,
    OutboundRepository,
)
from vigilsite.services.email_sender import (
    EmailSender,
    MemoryEmailSender,
    ResendEmailSender,
)

logger = logging.getLogger(__name__)

BackendChoice = Literal["memory", "firestore"]
REQUIRED_SEED_COLUMNS: Final[frozenset[str]] = frozenset(
    {"company_name", "domain", "archetype", "target_role"}
)
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def compute_account_id(domain: str) -> str:
    """Derive a deterministic, Firestore-safe ``account_id`` from a normalized domain.

    Args:
        domain: Corporate domain string.

    Returns:
        Deterministic identifier formatted as ``acct_<12-hex>``.

    Raises:
        ValidationError: If ``domain`` is not a valid corporate hostname.
    """
    normalized = normalize_domain_name(domain)
    if normalized is None:
        raise ValidationError(f"Invalid corporate domain for account_id: '{domain}'.")
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
    return f"acct_{digest}"


def _parse_iso_date_arg(raw: str | None) -> date | None:
    """Parse an optional ``YYYY-MM-DD`` CLI date flag."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if _ISO_DATE_RE.fullmatch(cleaned) is None:
        raise ValidationError(f"Invalid --run-date '{raw}': expected YYYY-MM-DD.")
    try:
        return date.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValidationError(f"Invalid --run-date '{raw}': calendar date does not exist.") from exc


def _resolve_repositories(
    settings: Settings,
    *,
    backend: BackendChoice | None,
) -> tuple[OutboundRepository, TenantRepository]:
    """Instantiate matching outbound and tenant repositories for the selected backend."""
    selected = backend or settings.tenant_backend
    if selected == "firestore":
        return (
            FirestoreOutboundRepository(
                project=settings.gcp_project_id,
                database=settings.firestore_database,
            ),
            FirestoreTenantRepository(
                project=settings.gcp_project_id,
                database=settings.firestore_database,
            ),
        )
    return MemoryOutboundRepository(), MemoryTenantRepository()


def _resolve_email_sender(settings: Settings) -> EmailSender:
    """Instantiate the configured transactional email sender."""
    if settings.email_backend == "resend":
        return ResendEmailSender(
            api_key=settings.resend_api_key,
            from_email=settings.resend_from_email,
        )
    return MemoryEmailSender()


def _write_json_atomic(path: Path, payload: object) -> None:
    """Atomically write UTF-8 JSON to disk inside ``path.parent``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    tmp_path.replace(path)


def _detect_csv_delimiter(sample_line: str) -> str:
    """Detect ``;`` vs ``,`` delimiter on the CSV header line."""
    if sample_line.count(";") > sample_line.count(","):
        return ";"
    return ","


def _extract_optional_contact_field(
    raw_fields: dict[str, str],
    key: str,
    existing_value: str | None,
) -> str | None:
    """Read an optional CSV contact field while preserving control chars for validation."""
    if key not in raw_fields:
        return existing_value
    raw_val = raw_fields[key]
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_val):
        return raw_val
    cleaned = raw_val.strip(" ")
    if not cleaned:
        return existing_value
    return cleaned


def load_accounts_from_csv(
    csv_path: Path,
    *,
    existing_accounts: dict[str, OutboundAccount] | None = None,
    offline: bool = False,
    mx_auditor: Callable[[str | None], MxAuditResult] = audit_domain_mx_gateway,
    now: datetime | None = None,
) -> list[OutboundAccount]:
    """Load and validate curated corporate accounts from a local gitignored CSV.

    Supports required columns ``company_name,domain,archetype,target_role`` plus
    optional columns ``status``, ``contact_name``, ``contact_email``, and
    ``contact_linkedin_url`` (all strictly Firestore-only / never Git). Rejects
    malformed rows, invalid archetypes/domains/emails/LinkedIn URLs, and any
    accidental ``@`` in non-email columns without logging raw PII.

    Args:
        csv_path: Path to local CSV containing at least the 4 required columns.
        existing_accounts: Optional map of existing ``account_id -> OutboundAccount``
            used to preserve ``created_at``, ``last_contacted_at``, and omitted
            optional contact fields idempotently.
        offline: When True, skips live DoH MX auditing (retains existing or ``UNKNOWN``).
        mx_auditor: Passive MX gateway auditor callable.
        now: Optional UTC timestamp assigned to newly created accounts.

    Returns:
        Validated list of ``OutboundAccount`` DTOs deduplicated by ``account_id``.

    Raises:
        ValidationError: If the file is missing, headers are incomplete, or any
            non-empty row fails schema/PII validation.
    """
    if not csv_path.is_file():
        raise ValidationError(f"Accounts CSV file not found: '{csv_path.name}'.")

    try:
        raw_text = csv_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValidationError(f"Failed to read accounts CSV '{csv_path.name}': {exc}") from exc

    non_empty_lines = [line for line in raw_text.splitlines() if line.strip()]
    if not non_empty_lines:
        raise ValidationError("Accounts CSV file is empty.")

    delimiter = _detect_csv_delimiter(non_empty_lines[0])
    reader = csv.DictReader(io.StringIO(raw_text, newline=""), delimiter=delimiter)
    if reader.fieldnames is None:
        raise ValidationError("Accounts CSV header row is missing.")

    normalized_headers = {h.strip().lower() for h in reader.fieldnames if h and h.strip()}
    missing = sorted(REQUIRED_SEED_COLUMNS - normalized_headers)
    if missing:
        raise ValidationError(f"Accounts CSV is missing required columns: {', '.join(missing)}.")

    ts = now if now is not None else datetime.now(UTC)
    existing_map = existing_accounts or {}
    mx_cache: dict[str, MxGatewayType] = {}
    by_account_id: dict[str, OutboundAccount] = {}

    for row_num, raw_row in enumerate(reader, start=2):
        raw_fields = {
            (k.strip().lower() if isinstance(k, str) else ""): (v if isinstance(v, str) else "")
            for k, v in raw_row.items()
        }
        if not any(val.strip() for val in raw_fields.values()):
            continue

        company_name = raw_fields.get("company_name", "").strip()
        raw_domain = raw_fields.get("domain", "").strip()
        raw_archetype = raw_fields.get("archetype", "").strip().upper()
        target_role = raw_fields.get("target_role", "").strip()
        raw_status = (raw_fields.get("status", "").strip() or "ACTIVE").upper()

        if any("@" in field for field in (company_name, raw_domain, target_role)):
            raise ValidationError(
                f"Row {row_num}: personal email address ('@') is forbidden in non-email columns."
            )

        try:
            account_id = compute_account_id(raw_domain)
        except ValidationError as exc:
            raise ValidationError(f"Row {row_num}: {exc}") from exc

        existing = existing_map.get(account_id)
        normalized_domain = normalize_domain_name(raw_domain)
        if normalized_domain is None:
            raise ValidationError(f"Row {row_num}: invalid corporate domain '{raw_domain}'.")

        contact_name = _extract_optional_contact_field(
            raw_fields,
            "contact_name",
            existing.contact_name if existing is not None else None,
        )
        contact_email = _extract_optional_contact_field(
            raw_fields,
            "contact_email",
            existing.contact_email if existing is not None else None,
        )
        contact_linkedin_url = _extract_optional_contact_field(
            raw_fields,
            "contact_linkedin_url",
            existing.contact_linkedin_url if existing is not None else None,
        )

        mx_gateway: MxGatewayType
        if offline:
            mx_gateway = existing.mx_gateway if existing is not None else "UNKNOWN"
        else:
            if normalized_domain not in mx_cache:
                mx_cache[normalized_domain] = mx_auditor(normalized_domain).mx_gateway
            mx_gateway = mx_cache[normalized_domain]

        try:
            account = OutboundAccount(
                account_id=account_id,
                company_name=company_name,
                domain=normalized_domain,
                archetype=cast(AccountArchetype, raw_archetype),
                target_role=target_role,
                contact_name=contact_name,
                contact_email=contact_email,
                contact_linkedin_url=contact_linkedin_url,
                mx_gateway=mx_gateway,
                status=cast(AccountStatus, raw_status),
                last_contacted_at=existing.last_contacted_at if existing is not None else None,
                created_at=existing.created_at if existing is not None else ts,
            )
        except PydanticValidationError as exc:
            raise ValidationError(f"Row {row_num}: invalid account fields.") from exc

        by_account_id[account.account_id] = account

    return list(by_account_id.values())


def _build_arg_parser() -> argparse.ArgumentParser:
    """Build argument parser for ``python -m vigilsite.outbound.cli``."""
    parser = argparse.ArgumentParser(
        prog="vigilsite.outbound.cli",
        description="VigilSite automated weekly outbound preparation & account seeding CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser(
        "run",
        help="Run the weekly outbound pipeline against a compiled SQLite ICPE catalog.",
    )
    run_parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Path to compiled catalog.sqlite or catalog.sqlite.gz.",
    )
    run_parser.add_argument(
        "--run-date",
        default=None,
        help="Reference calendar date YYYY-MM-DD (defaults to today Europe/Paris).",
    )
    run_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview signals and linted drafts without mutating storage or sending emails.",
    )
    run_parser.add_argument(
        "--send-founder-email",
        action="store_true",
        help="Send founder-only outbound briefing strictly to FOUNDER_ADMIN_EMAILS.",
    )
    run_parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live DINUM and Cloudflare DoH MX network lookups.",
    )
    run_parser.add_argument(
        "--backend",
        choices=("memory", "firestore"),
        default=None,
        help="Override persistence backend (defaults to Settings.tenant_backend).",
    )
    run_parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional local gitignored directory to write JSON summary and lead previews.",
    )

    seed_parser = subparsers.add_parser(
        "seed-accounts",
        help="Seed curated corporate target accounts from a local gitignored CSV (Option 3A).",
    )
    seed_parser.add_argument(
        "--csv",
        type=Path,
        required=True,
        help=(
            "Path to local CSV with required columns company_name,domain,archetype,target_role "
            "and optional Firestore-only columns status,contact_name,contact_email,"
            "contact_linkedin_url."
        ),
    )
    seed_parser.add_argument(
        "--backend",
        choices=("memory", "firestore"),
        default=None,
        help="Override persistence backend (defaults to Settings.tenant_backend).",
    )
    seed_parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live Cloudflare DoH MX lookups during account seeding.",
    )
    seed_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate CSV rows without writing to the outbound repository.",
    )
    return parser


def _handle_run_command(
    args: argparse.Namespace,
    *,
    settings: Settings,
    outbound_repo: OutboundRepository | None = None,
    tenant_repo: TenantRepository | None = None,
    email_sender: EmailSender | None = None,
) -> int:
    """Execute the ``run`` subcommand."""
    ref_date = _parse_iso_date_arg(args.run_date)
    if outbound_repo is None or tenant_repo is None:
        resolved_outbound, resolved_tenant = _resolve_repositories(settings, backend=args.backend)
        outbound_repo = outbound_repo or resolved_outbound
        tenant_repo = tenant_repo or resolved_tenant

    resolved_sender = email_sender or _resolve_email_sender(settings)
    service = OutboundService(
        outbound_repo=outbound_repo,
        settings=settings,
        tenant_repo=tenant_repo,
        email_sender=resolved_sender,
    )
    summary = service.run_weekly_pipeline(
        args.input,
        ref_date=ref_date,
        dry_run=bool(args.dry_run),
        send_founder_email=bool(args.send_founder_email),
        dinum_offline=bool(args.offline),
        mx_offline=bool(args.offline),
    )

    if args.output_dir is not None:
        out_dir: Path = args.output_dir
        date_slug = summary.run_date.isoformat()
        _write_json_atomic(
            out_dir / f"outbound_summary_{date_slug}.json",
            summary.model_dump(mode="json"),
        )
        _write_json_atomic(
            out_dir / f"outbound_leads_{date_slug}.json",
            {
                "run_date": date_slug,
                "period_key": summary.period_key,
                "dry_run": summary.dry_run,
                "new_leads": [lead.model_dump(mode="json") for lead in service.last_prepared_leads],
                "due_followups": [
                    lead.model_dump(mode="json") for lead in service.last_due_followups
                ],
            },
        )

    print(json.dumps(summary.model_dump(mode="json"), ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def _handle_seed_accounts_command(
    args: argparse.Namespace,
    *,
    settings: Settings,
    outbound_repo: OutboundRepository | None = None,
) -> int:
    """Execute the ``seed-accounts`` subcommand."""
    selected_backend: str = args.backend or settings.tenant_backend
    if outbound_repo is None:
        outbound_repo, _ = _resolve_repositories(settings, backend=args.backend)

    existing_map = {acc.account_id: acc for acc in outbound_repo.list_accounts(limit=1000)}
    accounts = load_accounts_from_csv(
        args.csv,
        existing_accounts=existing_map,
        offline=bool(args.offline),
    )

    upserted = 0
    if not args.dry_run:
        for account in accounts:
            outbound_repo.upsert_account(account)
            upserted += 1

    print(
        json.dumps(
            {
                "backend": selected_backend,
                "dry_run": bool(args.dry_run),
                "validated_accounts": len(accounts),
                "upserted_accounts": upserted,
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    outbound_repo: OutboundRepository | None = None,
    tenant_repo: TenantRepository | None = None,
    email_sender: EmailSender | None = None,
    settings: Settings | None = None,
) -> int:
    """CLI entrypoint for ``python -m vigilsite.outbound.cli``.

    Args:
        argv: Optional argument sequence (defaults to ``sys.argv[1:]``).
        outbound_repo: Optional injected repository for deterministic testing.
        tenant_repo: Optional injected tenant repository for deterministic testing.
        email_sender: Optional injected email sender for deterministic testing.
        settings: Optional pre-built ``Settings`` instance for testing.

    Returns:
        Exit code ``0`` on success, ``2`` on validation error, ``1`` on runtime/policy error.
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    args = _build_arg_parser().parse_args(argv)

    try:
        resolved_settings = settings if settings is not None else Settings()
    except Exception as exc:
        logger.error("Failed to load Settings (%s).", type(exc).__name__)
        return 1

    try:
        if args.command == "run":
            return _handle_run_command(
                args,
                settings=resolved_settings,
                outbound_repo=outbound_repo,
                tenant_repo=tenant_repo,
                email_sender=email_sender,
            )
        if args.command == "seed-accounts":
            return _handle_seed_accounts_command(
                args,
                settings=resolved_settings,
                outbound_repo=outbound_repo,
            )
        logger.error("Unknown command: %s", args.command)
        return 2
    except ValidationError as exc:
        logger.error("Outbound CLI validation failed: %s", exc)
        return 2
    except VigilSiteError as exc:
        logger.error("Outbound CLI failed (%s): %s", exc.error_code, exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
