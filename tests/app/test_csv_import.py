"""Unit tests for CsvImportService validation, classification, limits, and commit."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from vigilsite.domain.models import (
    AuthenticatedContext,
    SiteDossier,
    User,
    Workspace,
)
from vigilsite.domain.tiers import TierCode
from vigilsite.exceptions import (
    ForbiddenError,
    NotFoundError,
    QuotaExceededError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.services.csv_import_service import (
    ALLOWED_EXTENSIONS,
    MAX_CSV_BYTES,
    MAX_CSV_ROWS,
    MAX_DIAGNOSTIC_CSV_BYTES,
    MAX_DIAGNOSTIC_CSV_ROWS,
    CsvImportService,
)

from .test_quotas_and_swaps import FakeCatalogRepository, FakeTenantRepository

BASE_NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=UTC)
PDF_BASE = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"


def _make_site(site_id: str, siret: str, name: str, dept: str = "59") -> SiteDossier:
    return SiteDossier(
        site_id=site_id,
        siret=siret,
        siren=siret[:9],
        name=name,
        city="Lille",
        dept=dept,
        regime="AUTORISATION",
        status_code="OPEN",
        status_label="En cours",
        pdf_url=f"{PDF_BASE}/{site_id}",
    )


def _seed_ctx(
    tenant: FakeTenantRepository,
    workspace_id: str,
    *,
    tier: TierCode,
    siret_limit: int,
    member_limit: int = 3,
    status: str = "active",
) -> AuthenticatedContext:
    ws = Workspace(
        workspace_id=workspace_id,
        name=f"Workspace {workspace_id}",
        domain="cabinet-ssp-demo.fr",
        tier=tier,
        siret_limit=siret_limit,
        member_limit=member_limit,
        status="suspended" if status == "suspended" else "active",
        created_at=BASE_NOW,
        updated_at=BASE_NOW,
    )
    user = User(
        user_id=f"usr-{workspace_id}",
        email_canonical=f"user@{workspace_id}.fr",
        email_masked=f"u***@{workspace_id}.fr",
        domain=f"{workspace_id}.fr",
        created_at=BASE_NOW,
    )
    return tenant.seed_workspace(ws, user)


@pytest.fixture
def catalog() -> FakeCatalogRepository:
    return FakeCatalogRepository(
        dossiers=[
            _make_site("0003800001", "89058387500020", "CL Dunkerque"),
            _make_site("0003800002", "89058387500038", "CL Calais"),
            _make_site("0003800003", "31963279000048", "Usine Chimie Nord"),
            _make_site("0003800004", "41234567800019", "Entrepot Sud", dept="13"),
        ]
    )


class TestCsvImportSecurityGates:
    """Enforce paid-tier gate, file size/row caps, extension allowlist, and binary rejection."""

    def test_free_tier_is_forbidden_from_csv_import(self, catalog: FakeCatalogRepository) -> None:
        """Free workspaces receive 403 ForbiddenError on preview_upload, preview_text, confirm."""
        tenant = FakeTenantRepository()
        ctx_free = _seed_ctx(tenant, "ws-free", tier="free", siret_limit=5, member_limit=1)
        svc = CsvImportService(tenant, catalog)

        with pytest.raises(ForbiddenError):
            svc.preview_upload(ctx_free, filename="sites.csv", raw_bytes=b"89058387500020\n")
        with pytest.raises(ForbiddenError):
            svc.preview_text(ctx_free, filename="sites.csv", text="89058387500020\n")
        with pytest.raises(ForbiddenError):
            svc.confirm_import(ctx_free, site_ids=["0003800001"], now=BASE_NOW)

    def test_suspended_paid_workspace_is_rejected(self, catalog: FakeCatalogRepository) -> None:
        """Suspended paid workspaces cannot run CSV preview or confirm."""
        tenant = FakeTenantRepository()
        ctx = _seed_ctx(tenant, "ws-susp", tier="essentiel", siret_limit=25, status="suspended")
        svc = CsvImportService(tenant, catalog)

        with pytest.raises(WorkspaceSuspendedError):
            svc.preview_text(ctx, filename="sites.csv", text="89058387500020\n")
        with pytest.raises(WorkspaceSuspendedError):
            svc.confirm_import(ctx, site_ids=["0003800001"], now=BASE_NOW)

    def test_rejects_oversized_upload_over_512kb(self, catalog: FakeCatalogRepository) -> None:
        """Uploads exceeding MAX_CSV_BYTES (512 KiB) fail closed with ValidationError."""
        assert MAX_CSV_BYTES == 512 * 1024
        tenant = FakeTenantRepository()
        ctx = _seed_ctx(tenant, "ws-paid", tier="essentiel", siret_limit=25)
        svc = CsvImportService(tenant, catalog)

        oversized = b"a" * (MAX_CSV_BYTES + 1)
        with pytest.raises(ValidationError):
            svc.preview_upload(ctx, filename="huge.csv", raw_bytes=oversized)

    def test_rejects_null_bytes_and_invalid_utf8_binary_payloads(
        self, catalog: FakeCatalogRepository
    ) -> None:
        """Null bytes and non-UTF-8 binary blobs are rejected cleanly."""
        tenant = FakeTenantRepository()
        ctx = _seed_ctx(tenant, "ws-paid", tier="essentiel", siret_limit=25)
        svc = CsvImportService(tenant, catalog)

        with pytest.raises(ValidationError):
            svc.preview_upload(ctx, filename="evil.csv", raw_bytes=b"89058387500020\x00\n")
        with pytest.raises(ValidationError):
            svc.preview_upload(ctx, filename="bin.csv", raw_bytes=b"\xff\xfe\x80\x81")
        with pytest.raises(ValidationError):
            svc.preview_text(ctx, filename="evil.csv", text="89058387500020\x00")

    @pytest.mark.parametrize(
        "bad_filename",
        [
            "malware.exe",
            "sheet.xlsx",
            "archive.csv.zip",
            "noextension",
            "",
            "../../etc/passwd",
            "..\\..\\evil.bat",
            "null\x00.csv",
        ],
    )
    def test_rejects_disallowed_extensions(
        self, catalog: FakeCatalogRepository, bad_filename: str
    ) -> None:
        """Only .csv and .txt extensions are allowed."""
        assert ALLOWED_EXTENSIONS == frozenset({".csv", ".txt"})
        tenant = FakeTenantRepository()
        ctx = _seed_ctx(tenant, "ws-paid", tier="essentiel", siret_limit=25)
        svc = CsvImportService(tenant, catalog)

        with pytest.raises(ValidationError):
            svc.preview_upload(ctx, filename=bad_filename, raw_bytes=b"89058387500020\n")

    def test_sanitizes_traversal_filenames_without_disk_writes(
        self, catalog: FakeCatalogRepository
    ) -> None:
        """POSIX and Windows path prefixes are stripped to basename only."""
        tenant = FakeTenantRepository()
        ctx = _seed_ctx(tenant, "ws-paid", tier="essentiel", siret_limit=25)
        svc = CsvImportService(tenant, catalog)

        rep_posix = svc.preview_upload(
            ctx, filename="../../secret/sites.csv", raw_bytes=b"89058387500020\n"
        )
        assert rep_posix.filename == "sites.csv"

        rep_win = svc.preview_upload(
            ctx, filename="C:\\Users\\alice\\Downloads\\export.txt", raw_bytes=b"89058387500020\n"
        )
        assert rep_win.filename == "export.txt"

    def test_rejects_more_than_500_data_rows(self, catalog: FakeCatalogRepository) -> None:
        """CSV inputs exceeding MAX_CSV_ROWS (500) are rejected."""
        assert MAX_CSV_ROWS == 500
        tenant = FakeTenantRepository()
        ctx = _seed_ctx(tenant, "ws-paid", tier="enterprise", siret_limit=500)
        svc = CsvImportService(tenant, catalog)

        lines = ["SIRET;Nom"] + [f"100000000{idx:05d};Site {idx}" for idx in range(501)]
        with pytest.raises(ValidationError):
            svc.preview_text(ctx, filename="too_many.csv", text="\n".join(lines))


class TestCsvPreviewClassificationAndAtomicConfirm:
    """Verify row classifications (READY, HQ_MATCH, DUPLICATE, INVALID, UNKNOWN) and commit."""

    def test_classifies_all_five_row_statuses_with_bom_and_delimiters(
        self, catalog: FakeCatalogRepository
    ) -> None:
        """Handles UTF-8 BOM, header skip, ;/,/tab delimiters, formatting, and all 5 statuses."""
        tenant = FakeTenantRepository()
        ctx = _seed_ctx(tenant, "ws-paid", tier="essentiel", siret_limit=25)
        # Pre-watch site 0003800004 so it reports as DUPLICATE (already watched)
        tenant.add_watchlist_entry_atomic("ws-paid", "0003800004", ctx.user.user_id, now=BASE_NOW)
        svc = CsvImportService(tenant, catalog)

        csv_payload = (
            "SIRET;Libelle\n"
            "890 583 875 00020;Site Dunkerque\n"  # READY (spaces stripped)
            "890.583.875-00020,Doublon fichier\n"  # DUPLICATE (in-file)
            "41234567800019\tDeja suivi\n"  # DUPLICATE (already watched)
            "319 632 790 00014;Siege Social HQ\n"  # HQ_MATCH (SIREN 319632790 -> 0003800003)
            "12345;Trop court\n"  # INVALID
            "99999999900099;Inconnu Georisques\n"  # UNKNOWN
        ).encode("utf-8-sig")

        report = svc.preview_upload(ctx, filename="portefeuille.csv", raw_bytes=csv_payload)
        assert report.filename == "portefeuille.csv"
        assert report.total_rows == 6
        assert report.ready_count == 1
        assert report.duplicate_count == 2
        assert report.hq_match_count == 1
        assert report.invalid_count == 1
        assert report.unknown_count == 1
        assert report.remaining_quota == 24

        statuses = [row.status for row in report.rows]
        assert statuses == ["READY", "DUPLICATE", "DUPLICATE", "HQ_MATCH", "INVALID", "UNKNOWN"]
        assert report.rows[0].matched_site is not None
        assert report.rows[0].matched_site.site_id == "0003800001"
        assert report.rows[3].siren_candidates[0].site_id == "0003800003"
        assert report.rows[4].normalized_siret is None
        # Verify localized French Step-2 UI reasons with zero raw ampersands
        assert all("&" not in row.reason for row in report.rows)
        assert "prêt à importer" in report.rows[0].reason
        assert "Doublon" in report.rows[1].reason
        assert "déjà suivi" in report.rows[2].reason
        assert "SIREN 319632790" in report.rows[3].reason
        assert "14 chiffres attendus" in report.rows[4].reason
        assert "Géorisques" in report.rows[5].reason

    def test_confirm_import_is_all_or_nothing_on_quota_and_unknown_sites(
        self, catalog: FakeCatalogRepository
    ) -> None:
        """Batch commit rejects unknown sites or quota overflows with zero partial writes."""
        tenant = FakeTenantRepository()
        # Tight quota of 2 SIRET on paid workspace to test all-or-nothing overflow
        ctx = _seed_ctx(tenant, "ws-paid", tier="essentiel", siret_limit=2)
        svc = CsvImportService(tenant, catalog)

        # Invalid site_id format
        with pytest.raises(ValidationError):
            svc.confirm_import(ctx, site_ids=["../etc/passwd"], now=BASE_NOW)

        # Empty selection
        with pytest.raises(ValidationError):
            svc.confirm_import(ctx, site_ids=[], now=BASE_NOW)

        # Unknown catalog site -> zero writes
        with pytest.raises(NotFoundError):
            svc.confirm_import(ctx, site_ids=["0003800001", "9999999999"], now=BASE_NOW)
        assert tenant.count_watchlist("ws-paid") == 0

        # 3 unique sites > limit of 2 -> QuotaExceededError, zero partial writes
        with pytest.raises(QuotaExceededError):
            svc.confirm_import(
                ctx,
                site_ids=["0003800001", "0003800002", "0003800003"],
                now=BASE_NOW,
            )
        assert tenant.count_watchlist("ws-paid") == 0

        # 2 unique sites (with a duplicate in input) succeeds atomically
        added, total = svc.confirm_import(
            ctx,
            site_ids=["0003800001", "0003800001", "0003800002"],
            now=BASE_NOW + timedelta(seconds=5),
        )
        assert len(added) == 2
        assert total == 2
        assert {e.site_id for e in tenant.list_watchlist("ws-paid")} == {
            "0003800001",
            "0003800002",
        }

    def test_free_diagnostic_available_on_free_tier_and_suppresses_risk_below_k10(
        self, catalog: FakeCatalogRepository
    ) -> None:
        """Free diagnostic runs read-only on Free workspaces and enforces k >= 10."""
        tenant = FakeTenantRepository()
        ctx_free = _seed_ctx(tenant, "ws-free-diag", tier="free", siret_limit=5, member_limit=1)
        svc = CsvImportService(tenant, catalog)

        report = svc.diagnostic_free_text(
            ctx_free,
            text="89058387500020\n31963279099999\nBAD\n99999999900099\n",
            filename="free_diag.csv",
        )
        assert report.filename == "free_diag.csv"
        assert report.total_rows == 4
        assert report.valid_sirets_count == 3
        assert report.matched_icpe_count == 2
        assert report.hq_siren_detected_count == 1
        assert report.invalid_count == 1
        assert report.unknown_count == 1
        assert report.risk_suppressed_below_min_batch is True
        assert report.apmd_active_count is None
        assert report.overdue_count is None
        assert report.suspension_risk_count is None
        assert report.lifted_count is None
        assert tenant.count_watchlist("ws-free-diag") == 0

        susp_ctx = _seed_ctx(tenant, "ws-susp-diag", tier="free", siret_limit=5, status="suspended")
        with pytest.raises(WorkspaceSuspendedError):
            svc.diagnostic_free_upload(susp_ctx, filename="s.csv", raw_bytes=b"89058387500020\n")

    def test_free_diagnostic_allows_up_to_5000_rows_and_2mib_and_rejects_excess(
        self, catalog: FakeCatalogRepository
    ) -> None:
        """Diagnostic allows up to 5 000 rows / 2 MiB while paid preview stays at 500 / 512 KiB."""
        assert MAX_DIAGNOSTIC_CSV_ROWS == 5_000
        assert MAX_DIAGNOSTIC_CSV_BYTES == 2 * 1024 * 1024
        tenant = FakeTenantRepository()
        ctx_free = _seed_ctx(tenant, "ws-free-5k", tier="free", siret_limit=5, member_limit=1)
        svc = CsvImportService(tenant, catalog)

        # 5 000 rows (~650 KiB > 512 KiB paid cap) succeeds in memory.
        rows_5000 = ["SIRET;Nom;Adresse;Commune;CodePostal;Ref"] + [
            (
                f"100000000{idx:05d};Etablissement industriel numero {idx:05d};"
                "12 Avenue de la Logistique Zone Industrielle Nord;59000;Lille;REF-ICPE"
            )
            for idx in range(5_000)
        ]
        payload_5000 = "\n".join(rows_5000).encode("utf-8")
        assert len(payload_5000) > MAX_CSV_BYTES
        assert len(payload_5000) < MAX_DIAGNOSTIC_CSV_BYTES

        report = svc.diagnostic_free_upload(
            ctx_free,
            filename="grand_parc_5000.csv",
            raw_bytes=payload_5000,
        )
        assert report.total_rows == 5_000
        assert report.valid_sirets_count == 5_000
        assert report.risk_suppressed_below_min_batch is True

        # 5 001 rows fails closed with ValidationError.
        rows_5001 = rows_5000 + ["10000000005000;Ligne en trop"]
        with pytest.raises(ValidationError):
            svc.diagnostic_free_text(ctx_free, filename="too_many.csv", text="\n".join(rows_5001))

        # Payload > 2 MiB fails closed with ValidationError.
        with pytest.raises(ValidationError):
            svc.diagnostic_free_upload(
                ctx_free,
                filename="huge.csv",
                raw_bytes=b"1" * (MAX_DIAGNOSTIC_CSV_BYTES + 1),
            )
