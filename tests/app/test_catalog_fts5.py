"""TDD test suite for SQLite FTS5 ICPE catalog builder and read-only repository.

Covers compilation of real ``sample_250.json``, FTS5 search, exact SIRET and
SIREN HQ lookups, SQLi/FTS5 injection resistance, read-only enforcement,
chronological compliance deadline computation, and atomic GCS catalog loading.
"""

from __future__ import annotations

import gzip
import json
import sqlite3
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from vigilsite.catalog.builder import build_catalog_from_json
from vigilsite.catalog.builder import main as builder_cli_main
from vigilsite.domain.models import GEORISQUES_PDF_URL_PREFIX
from vigilsite.exceptions import CatalogUnavailableError, ValidationError
from vigilsite.repositories.interfaces import CatalogRepository
from vigilsite.repositories.sqlite_catalog import (
    SqliteCatalogRepository,
    build_safe_fts5_query,
    download_catalog_from_gcs,
)

SAMPLE_250_PATH = (
    Path(__file__).resolve().parents[2] / "sample" / "sandbox" / "data" / "sample_250.json"
)


@pytest.fixture(scope="module")
def built_sample_catalog_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Compile the real 250-site sample dataset into a temporary SQLite catalog."""
    out_dir = tmp_path_factory.mktemp("catalog")
    sqlite_path = out_dir / "catalog.sqlite"
    meta = build_catalog_from_json(SAMPLE_250_PATH, sqlite_path, write_gzip=True)
    assert meta.source_count == 250
    return sqlite_path


@pytest.fixture
def catalog_repo(built_sample_catalog_path: Path) -> Iterator[SqliteCatalogRepository]:
    """Open a read-only SqliteCatalogRepository backed by the compiled sample."""
    repo = SqliteCatalogRepository(built_sample_catalog_path)
    yield repo
    repo.close()


class _FakeBlob:
    """Minimal GCS Blob stand-in for testing atomic catalog downloads."""

    def __init__(self, payload: bytes, *, size: int | None = None) -> None:
        self._payload = payload
        self.size = len(payload) if size is None else size

    def reload(self) -> None:
        """No-op metadata refresh."""

    def download_to_file(self, file_obj: Any) -> None:
        """Write fake payload bytes into the destination stream."""
        file_obj.write(self._payload)


class _FakeBucket:
    """Minimal GCS Bucket stand-in."""

    def __init__(self, blobs: dict[str, _FakeBlob]) -> None:
        self._blobs = blobs

    def blob(self, name: str) -> _FakeBlob:
        if name not in self._blobs:
            raise FileNotFoundError(name)
        return self._blobs[name]


class _FakeStorageClient:
    """Minimal GCS Client stand-in."""

    def __init__(self, buckets: dict[str, _FakeBucket]) -> None:
        self._buckets = buckets

    def bucket(self, name: str) -> _FakeBucket:
        if name not in self._buckets:
            raise KeyError(name)
        return self._buckets[name]


def test_build_catalog_from_sample_250_and_gzip(built_sample_catalog_path: Path) -> None:
    """Builder produces valid SQLite FTS5 file and gzip archive with 250 sites."""
    gz_path = built_sample_catalog_path.with_suffix(".sqlite.gz")
    assert built_sample_catalog_path.is_file()
    assert gz_path.is_file()

    # No leftover temporary files in output directory.
    leftovers = [p for p in built_sample_catalog_path.parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []

    # Verify gzip archive decompresses to a valid SQLite header.
    with gzip.open(gz_path, "rb") as handle:
        header = handle.read(16)
    assert header == b"SQLite format 3\x00"


def test_catalog_builder_cli_entrypoint(tmp_path: Path) -> None:
    """CLI module builds SQLite + gzip catalog cleanly."""
    output_path = tmp_path / "cli_catalog.sqlite"
    exit_code = builder_cli_main(
        [
            "--input",
            str(SAMPLE_250_PATH),
            "--output",
            str(output_path),
            "--gzip",
        ]
    )
    assert exit_code == 0
    assert output_path.is_file()
    assert output_path.with_suffix(".sqlite.gz").is_file()


def test_builder_supports_jsonl_and_strips_untrusted_pdf_urls(tmp_path: Path) -> None:
    """Builder normalizes JSONL input and strips any non-Georisques PDF URLs."""
    records = [
        {
            "site_id": "0009900001",
            "siret": "12345678900011",
            "siren": "123456789",
            "establishment_name": "USINE TEST ALPHA",
            "location": {
                "address": "1 rue Industrielle",
                "postal_code": "69001",
                "municipality": "Lyon",
                "department": "69",
            },
            "classification": {
                "regime": "AUTORISATION",
                "seveso_status": "SEUIL_HAUT",
                "is_ied": True,
                "rubriques": ["1510"],
            },
            "act_date": "2026-09-01",
            "enforcement_status": {
                "code": "OVERDUE",
                "label_fr": "Échéance dépassée",
                "earliest_deadline_date": "2026-10-01",
            },
            "financial_exposure": {"suspension_risk": True, "has_fine_or_astreinte": False},
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "MAJOR",
                    "summary": "Défaut sprinklage.",
                    "compliance_deadline_date": "2026-10-01",
                    "source_pdf_page": 2,
                }
            ],
            "source_pdf_url": "javascript:alert(1)",
            "source_pdf_pages": 3,
            "source_pdf_is_scanned": True,
            "timeline": [
                {
                    "date": "2026-09-01",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "source_pdf_url": "https://evil.example.com/fake.pdf",
                },
                {
                    "date": "2026-08-01",
                    "act_type": "INSPECTION_REPORT",
                    "source_pdf_url": (
                        f"{GEORISQUES_PDF_URL_PREFIX}webappReport/ws/installations/inspection/ok1"
                    ),
                },
            ],
        },
        {
            "site_id": "0009900002",
            "siret": None,
            "siren": None,
            "establishment_name": "SITE SANS APMD",
            "location": {"municipality": "Lille", "department": "59"},
            "classification": {"regime": "ENREGISTREMENT", "seveso_status": "NON_SEVESO"},
            "enforcement_status": {"code": "NONE", "label_fr": "Aucune APMD publiée"},
            "source_pdf_url": "http://www.georisques.gouv.fr/insecure.pdf",
        },
    ]
    jsonl_path = tmp_path / "records.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    out_db = tmp_path / "jsonl_catalog.sqlite"
    meta = build_catalog_from_json(jsonl_path, out_db)
    assert meta.source_count == 2

    repo = SqliteCatalogRepository(out_db)
    try:
        alpha = repo.get_site_dossier("0009900001")
        assert alpha is not None
        assert alpha.pdf_url is None
        assert alpha.timeline[0].source_pdf_url is None
        assert alpha.timeline[1].source_pdf_url is not None
        assert alpha.timeline[1].source_pdf_url.startswith(GEORISQUES_PDF_URL_PREFIX)
        assert alpha.ai_summary
        assert "L.171-8 II" in alpha.ai_summary
        assert "certif" not in alpha.ai_summary.lower()

        clean = repo.get_site_dossier("0009900002")
        assert clean is not None
        assert clean.pdf_url is None
        assert clean.ai_summary
        assert "ne vaut pas attestation de conformité" in clean.ai_summary.lower()
    finally:
        repo.close()


def test_repository_protocol_and_meta_and_health(catalog_repo: SqliteCatalogRepository) -> None:
    """Repository satisfies CatalogRepository protocol and reports healthy meta."""
    assert isinstance(catalog_repo, CatalogRepository)
    assert catalog_repo.health_check() is True

    meta = catalog_repo.get_meta()
    assert meta.source_count == 250
    assert meta.schema_version == "1"
    assert meta.synced_at is not None
    assert "Géorisques" in meta.source_attribution


def test_exact_site_dossier_and_siret_lookup(catalog_repo: SqliteCatalogRepository) -> None:
    """Exact site_id and 14-digit SIRET lookups return full normalized records."""
    assert catalog_repo.site_exists("0003802000") is True
    assert catalog_repo.site_exists("9999999999") is False

    summary = catalog_repo.get_site_by_siret("89058387500020")
    assert summary is not None
    assert summary.site_id == "0003802000"
    assert summary.name == "CL DUNKERQUE"
    assert summary.siren == "890583875"
    assert summary.dept == "59"
    assert summary.is_ied is True
    assert summary.suspension_risk is False

    susp_site = catalog_repo.get_site_by_siret("80782657300014")
    assert susp_site is not None
    assert susp_site.site_id == "0003700143"
    assert susp_site.suspension_risk is True
    assert summary.pdf_url is not None
    assert summary.pdf_url.startswith(GEORISQUES_PDF_URL_PREFIX)

    dossier = catalog_repo.get_site_dossier("0003802000")
    assert dossier is not None
    assert dossier.address == "Port 7255"
    assert dossier.postal_code == "59630"
    assert dossier.dreal == "DREAL HdF"
    assert dossier.stats.inspections_total == 15
    assert dossier.stats.apmd_total == 10
    assert len(dossier.rubriques) == 9
    assert len(dossier.non_conformities) == 4
    assert dossier.non_conformities[0].category == "FIRE_SAFETY_SPRINKLER"
    assert len(dossier.timeline) > 10
    # Verify nested ocr_summary was flattened cleanly into TimelineEvent.
    extracted_events = [ev for ev in dossier.timeline if ev.summary]
    assert len(extracted_events) >= 3
    assert dossier.ai_summary
    assert "autorisation" in dossier.ai_summary.lower()
    assert "conforme" not in dossier.ai_summary.lower()

    susp_dossier = catalog_repo.get_site_dossier("0003700143")
    assert susp_dossier is not None
    assert "L.171-8 II" in susp_dossier.ai_summary

    batch_sirets = catalog_repo.get_sites_by_sirets(
        ["89058387500020", "54207327500050", "00000000000000"]
    )
    assert set(batch_sirets.keys()) == {"89058387500020", "54207327500050"}

    batch_ids = catalog_repo.get_sites_by_ids(["0003802000", "0003801387", "0000000000"])
    assert {s.site_id for s in batch_ids} == {"0003802000", "0003801387"}

    batch_dossiers = catalog_repo.get_dossiers_by_ids(["0003802000", "0003801387"])
    assert len(batch_dossiers) == 2
    assert catalog_repo.get_sites_by_ids([]) == []
    assert catalog_repo.get_dossiers_by_ids([]) == []
    assert catalog_repo.get_sites_by_sirets([]) == {}
    assert catalog_repo.find_sites_by_sirens([]) == {}


def test_siren_hq_lookup_returns_multiple_sites(catalog_repo: SqliteCatalogRepository) -> None:
    """9-digit SIREN lookup resolves all establishments under the same parent entity."""
    sites = catalog_repo.find_sites_by_siren("503681801")
    assert len(sites) == 3
    assert all(s.siren == "503681801" for s in sites)

    grouped = catalog_repo.find_sites_by_sirens(["503681801", "890583875", "999999999"])
    assert len(grouped["503681801"]) == 3
    assert len(grouped["890583875"]) == 1
    assert "999999999" not in grouped or grouped["999999999"] == []


def test_fts5_search_by_name_city_diacritics_rubrique_and_filters(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """FTS5 search supports SIRET with spaces, name, diacritics, rubrique, and filters."""
    # Formatted SIRET with spaces.
    by_siret = catalog_repo.search_sites("890 583 875 00020")
    assert by_siret
    assert by_siret[0].site_id == "0003802000"

    # Exact AIOT site_id.
    by_aiot = catalog_repo.search_sites("0003801387")
    assert by_aiot
    assert by_aiot[0].site_id == "0003801387"

    # Diacritic-insensitive city match ("Salome" -> "Salomé", "Lery" -> "Léry").
    salome_hits = catalog_repo.search_sites("Salome")
    assert any(s.site_id == "0003801373" for s in salome_hits)
    lery_hits = catalog_repo.search_sites("Lery")
    assert any(s.site_id == "0003900069" for s in lery_hits)

    # Rubrique / technical term match.
    rubrique_hits = catalog_repo.search_sites("ammoniac")
    assert any(s.site_id == "0003802000" for s in rubrique_hits)

    # Dept + status filters.
    filtered = catalog_repo.search_sites("", limit=50, dept="59", status_code="OVERDUE")
    assert len(filtered) > 0
    assert all(s.dept == "59" and s.status_code == "OVERDUE" for s in filtered)


@pytest.mark.parametrize(
    "payload",
    [
        "' OR 1=1 --",
        "' UNION SELECT name FROM sqlite_master --",
        '*"',
        "NEAR()",
        "NEAR(incendie eau, 2)",
        "OR NOT AND",
        'name:"*" OR site_id:*',
        "; DROP TABLE sites; --",
        "(((()))) *** ^^^ :::",
        "\x00\x01\x02",
    ],
)
def test_fts5_and_sqli_attack_payloads_are_neutralized(
    catalog_repo: SqliteCatalogRepository,
    payload: str,
) -> None:
    """Adversarial SQLi and FTS5 syntax payloads never raise or corrupt the catalog."""
    results = catalog_repo.search_sites(payload, limit=10)
    assert isinstance(results, list)
    assert len(results) <= 10
    assert catalog_repo.health_check() is True
    assert catalog_repo.get_meta().source_count == 250


def test_build_safe_fts5_query_strips_operators_and_quotes() -> None:
    """FTS5 sanitizer produces only double-quoted alphanumeric prefix tokens."""
    assert build_safe_fts5_query('*" NEAR()') == '"NEAR"*'
    assert build_safe_fts5_query("' OR 1=1 --") == '"OR"* "1"* "1"*'
    assert build_safe_fts5_query("   *** ---   ") == ""
    assert build_safe_fts5_query("CL Dunkerque (59)") == '"CL"* "Dunkerque"* "59"*'


def test_sqlite_catalog_strictly_read_only(catalog_repo: SqliteCatalogRepository) -> None:
    """Direct write attempt on the catalog connection is rejected by SQLite mode=ro."""
    with pytest.raises(sqlite3.OperationalError):
        catalog_repo._conn.execute("DELETE FROM sites")


def test_list_deadlines_for_sites_sorting_and_filtering(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Deadlines exclude LIFTED sites, compute days_remaining, and sort overdue-first."""
    # 0003802000: OPEN (deadline 2027-05-23, suspension_risk=True)
    # 0003801373: OVERDUE (NC1: 1 month from 2026-09-28 -> 2026-10-28, NC2: 6 months -> 2027-03-28)
    # 0006003397: LIFTED (must be excluded)
    ref = date(2026, 12, 15)
    entries = catalog_repo.list_deadlines_for_sites(
        ["0003802000", "0003801373", "0006003397"],
        reference_date=ref,
    )
    assert len(entries) >= 3
    assert all(e.site_id != "0006003397" for e in entries)
    assert entries[0].site_id == "0003801373"
    assert entries[0].deadline_date == date(2026, 10, 28)
    assert entries[0].is_overdue is True
    assert entries[0].days_remaining == (date(2026, 10, 28) - ref).days

    # Strictly chronological ordering.
    dates = [e.deadline_date for e in entries]
    assert dates == sorted(dates)


def test_download_catalog_from_gcs_atomic_and_safe(
    built_sample_catalog_path: Path,
    tmp_path: Path,
) -> None:
    """GCS loader decompresses, checks PRAGMA quick_check, and replaces atomically."""
    gz_bytes = built_sample_catalog_path.with_suffix(".sqlite.gz").read_bytes()
    client = _FakeStorageClient(
        {
            "vigilsite-lakehouse": _FakeBucket(
                {
                    "catalog/catalog.sqlite.gz": _FakeBlob(gz_bytes),
                    "catalog/corrupt.sqlite.gz": _FakeBlob(gzip.compress(b"not a sqlite file")),
                    "catalog/huge.sqlite.gz": _FakeBlob(gz_bytes),
                }
            )
        }
    )

    dest = tmp_path / "downloaded" / "catalog.sqlite"
    result_path = download_catalog_from_gcs(
        "vigilsite-lakehouse",
        "catalog/catalog.sqlite.gz",
        dest,
        storage_client=client,
    )
    assert result_path == dest.resolve()
    repo = SqliteCatalogRepository(result_path)
    try:
        assert repo.health_check() is True
        assert repo.get_meta().source_count == 250
    finally:
        repo.close()

    # Path traversal is rejected.
    with pytest.raises(ValidationError):
        download_catalog_from_gcs(
            "vigilsite-lakehouse",
            "catalog/catalog.sqlite.gz",
            tmp_path / ".." / "escape.sqlite",
            storage_client=client,
        )

    # Corrupt payload fails without clobbering existing valid file.
    with pytest.raises(CatalogUnavailableError):
        download_catalog_from_gcs(
            "vigilsite-lakehouse",
            "catalog/corrupt.sqlite.gz",
            dest,
            storage_client=client,
        )
    repo_after = SqliteCatalogRepository(dest)
    try:
        assert repo_after.get_meta().source_count == 250
    finally:
        repo_after.close()

    # Oversized decompressed payload (gzip bomb defense) fails cleanly.
    with pytest.raises(CatalogUnavailableError):
        download_catalog_from_gcs(
            "vigilsite-lakehouse",
            "catalog/huge.sqlite.gz",
            tmp_path / "too_small_cap.sqlite",
            max_bytes=1024,
            storage_client=client,
        )


def test_hot_reload_unlinks_previous_sqlite_files_across_three_swaps(tmp_path: Path) -> None:
    """P0-8: 3 consecutive GCS hot-reloads leave strictly 1 SQLite file in tmpfs."""
    import threading

    from vigilsite.catalog.builder import build_catalog_from_records

    gen_payloads: dict[str, bytes] = {}
    for gen_idx, gen_id in enumerate(("1001", "1002", "1003", "1004"), start=1):
        src_db = tmp_path / f"src_{gen_id}.sqlite"
        build_catalog_from_records(
            [
                {
                    "site_id": f"000990000{i}",
                    "establishment_name": f"SITE GEN {gen_id} #{i}",
                    "location": {"municipality": "Lyon", "department": "69"},
                    "classification": {"regime": "AUTORISATION"},
                    "ai_summary": "Synthèse LLM pré-indexée pour test." if i == 1 else "",
                    "ai_summary_model": "gemini-3.1-flash-lite-preview"
                    if i == 1
                    else "deterministic",
                }
                for i in range(1, gen_idx + 1)
            ],
            src_db,
            write_gzip=True,
        )
        gen_payloads[gen_id] = src_db.with_suffix(".sqlite.gz").read_bytes()

    state = {"gen": "1001"}

    class _VersionedBlob:
        @property
        def generation(self) -> str:
            return state["gen"]

        @property
        def size(self) -> int:
            return len(gen_payloads[state["gen"]])

        def reload(self) -> None:
            pass

        def download_to_file(self, fobj: Any) -> None:
            fobj.write(gen_payloads[state["gen"]])

    class _VersionedBucket:
        def blob(self, name: str) -> _VersionedBlob:
            return _VersionedBlob()

    class _VersionedClient:
        def bucket(self, name: str) -> _VersionedBucket:
            return _VersionedBucket()

    live_dir = tmp_path / "live_tmpfs"
    live_dir.mkdir()
    # Start directly at the unsuffixed base path (previously leaked forever on first swap!).
    base_db = live_dir / "vigilsite-catalog.sqlite"
    base_db.write_bytes(gzip.decompress(gen_payloads["1001"]))

    repo = SqliteCatalogRepository(
        base_db,
        gcs_bucket="vigilsite-lakehouse",
        gcs_object="catalog/catalog.sqlite.gz",
        refresh_interval_seconds=900,
        storage_client=_VersionedClient(),
        initial_generation="1001",
    )
    try:
        # Verify ai_summary_model is read cleanly from SQLite.
        dossier = repo.get_site_dossier("0009900001")
        assert dossier is not None
        assert dossier.ai_summary_model == "gemini-3.1-flash-lite-preview"

        for expected_count, next_gen in enumerate(("1002", "1003", "1004"), start=2):
            state["gen"] = next_gen
            assert repo.maybe_refresh_from_gcs(force=True) is True
            assert repo.get_meta().source_count == expected_count
            remaining = sorted(p.name for p in live_dir.glob("*.sqlite"))
            assert remaining == [f"vigilsite-catalog.{next_gen}.sqlite"]
            assert list(live_dir.glob("*.tmp")) == []

        # Verify non-blocking trigger_background_refresh() spawns a single daemon thread.
        started = threading.Event()
        release = threading.Event()
        download_calls = 0

        class _BlockingBlob(_VersionedBlob):
            def download_to_file(self, fobj: Any) -> None:
                nonlocal download_calls
                download_calls += 1
                started.set()
                release.wait(timeout=5.0)
                fobj.write(gen_payloads["1004"])

        class _BlockingBucket:
            def blob(self, name: str) -> _BlockingBlob:
                return _BlockingBlob()

        class _BlockingClient:
            def bucket(self, name: str) -> _BlockingBucket:
                return _BlockingBucket()

        state["gen"] = "1005"
        gen_payloads["1005"] = gen_payloads["1004"]
        repo._storage_client = _BlockingClient()

        spawned_first = repo.trigger_background_refresh(force=True)
        assert spawned_first is True
        assert started.wait(timeout=2.0) is True

        # Concurrent trigger while refresh is in progress is skipped (single daemon thread).
        assert repo.trigger_background_refresh(force=True) is False
        # Reads remain immediately available while background download runs.
        assert repo.get_site_summary("0009900001") is not None

        release.set()
        if repo._refresh_thread is not None:
            repo._refresh_thread.join(timeout=5.0)

        assert download_calls == 1
        remaining_after_bg = sorted(p.name for p in live_dir.glob("*.sqlite"))
        assert remaining_after_bg == ["vigilsite-catalog.1005.sqlite"]
    finally:
        repo.close()
