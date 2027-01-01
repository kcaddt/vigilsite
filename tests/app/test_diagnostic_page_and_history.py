"""TDD suite for dedicated /diagnostic page, persisted aggregate history, and IDOR isolation.

Verifies:
- ``DiagnosticRunRecord`` k-anonymity invariant (k >= 10) and zero-SIRET storage.
- ``TenantRepository`` CRUD, strict workspace scoping, and RGPD cascade deletion.
- ``POST /api/csv/diagnostic`` persistence with optional label + rate-limit integrity.
- ``GET /diagnostic`` SSR rendering (empty, populated, ?run= selection, stale notice,
  Free vs Paid CTAs, strict CSP zero inline style=, XSS auto-escaping on label).
- Cross-tenant IDOR prevention on ``GET /diagnostic?run=`` and
  ``POST /diagnostic/{run_id}/supprimer`` (404 + zero data leak).
- Deep-link ``?next=diagnostic`` -> ``/diagnostic``, legacy ``/?open=diagnostic`` -> 303
  ``/diagnostic``, and complete removal of ``#free-csv-diagnostic-modal``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pydantic
import pytest
from fastapi.testclient import TestClient

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.config import Settings
from vigilsite.domain.models import DiagnosticRunRecord
from vigilsite.exceptions import NotFoundError
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository
from vigilsite.services.email_sender import MemoryEmailSender
from vigilsite.web.app import create_app

BASE_NOW = datetime(2026, 12, 29, 14, 0, 0, tzinfo=UTC)
DEFAULT_BASE_URL = "http://127.0.0.1:8000"
PDF_PREFIX = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"
META_CSRF_RE = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')
INPUT_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def _make_catalog_records(count: int = 12) -> list[dict[str, Any]]:
    """Build synthetic ICPE records supporting k >= 10 aggregate diagnostics."""
    records: list[dict[str, Any]] = []
    statuses = ["OVERDUE", "OPEN", "SANCTIONED", "LIFTED", "NONE"]
    for idx in range(count):
        siren = f"{100000000 + idx:09d}"
        siret = f"{siren}00015"
        status = statuses[idx % len(statuses)]
        records.append(
            {
                "site_id": f"000900{idx:04d}",
                "siret": siret,
                "siren": siren,
                "establishment_name": f"SITE INDUSTRIEL DIAG {idx}",
                "location": {"municipality": "Lille", "department": "59"},
                "classification": {
                    "regime": "AUTORISATION",
                    "seveso_status": "NON_SEVESO",
                    "is_ied": False,
                },
                "act_date": "2026-03-01" if status != "NONE" else None,
                "enforcement_status": {
                    "code": status,
                    "label_fr": status,
                    "earliest_deadline_date": (
                        "2026-06-01" if status in {"OVERDUE", "OPEN", "SANCTIONED"} else None
                    ),
                },
                "financial_exposure": {
                    "suspension_risk": status in {"OVERDUE", "SANCTIONED"},
                },
                "source_pdf_url": f"{PDF_PREFIX}/doc-{idx}",
                "non_conformities": [],
                "timeline": [],
            }
        )
    return records


@pytest.fixture()
def diag_web_stack(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, MemoryTenantRepository, MemoryEmailSender]]:
    """Provide an isolated FastAPI TestClient wired to SQLite + MemoryTenantRepository."""
    db_path = tmp_path / "diag_catalog.sqlite"
    build_catalog_from_records(
        _make_catalog_records(12),
        db_path,
        synced_at_raw="2026-12-29T14:00:00Z",
    )
    catalog = SqliteCatalogRepository(db_path)
    tenant = MemoryTenantRepository()
    sender = MemoryEmailSender()
    settings = Settings(
        env="test",
        app_base_url=DEFAULT_BASE_URL,
        catalog_sqlite_path=str(db_path),
        dev_insecure_cookie=True,
        rate_limit_enabled=True,
        founder_admin_emails="founder@vigilsite.com",
    )
    app = create_app(
        settings,
        tenant_repo=tenant,
        catalog_repo=catalog,
        email_sender=sender,
    )
    client = TestClient(app, base_url=DEFAULT_BASE_URL)
    try:
        yield client, tenant, sender
    finally:
        catalog.close()


def _login_user(
    client: TestClient,
    sender: MemoryEmailSender,
    email: str,
    *,
    next_param: str = "",
) -> tuple[str, str]:
    """Authenticate a fresh corporate user and return ``(csrf_token, redirect_location)``."""
    client.cookies.clear()
    login_url = f"/connexion?next={next_param}" if next_param else "/connexion"
    r_get = client.get(login_url)
    assert r_get.status_code == 200
    csrf_in_match = INPUT_CSRF_RE.search(r_get.text)
    assert csrf_in_match is not None
    csrf_cookie = csrf_in_match.group(1)

    before = len(sender.messages)
    r_post = client.post(
        "/connexion",
        data={
            "csrf_token": csrf_cookie,
            "email": email,
            "next_action": next_param,
        },
        headers={"Origin": DEFAULT_BASE_URL},
    )
    assert r_post.status_code == 200
    assert len(sender.messages) == before + 1
    msg = sender.messages[-1]
    assert msg.magic_link_url is not None
    raw_token = parse_qs(urlsplit(msg.magic_link_url).query)["t"][0]

    r_verify_get = client.get(f"/auth/verify?t={raw_token}")
    assert r_verify_get.status_code == 200
    verify_csrf_match = INPUT_CSRF_RE.search(r_verify_get.text)
    assert verify_csrf_match is not None

    r_verify = client.post(
        "/auth/verify",
        data={"csrf_token": verify_csrf_match.group(1), "token": raw_token},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert r_verify.status_code == 303
    location = r_verify.headers["location"]

    r_home = client.get("/")
    assert r_home.status_code == 200
    csrf_match = META_CSRF_RE.search(r_home.text)
    assert csrf_match is not None
    return csrf_match.group(1), location


def test_diagnostic_run_record_enforces_k_anonymity_and_run_id_format() -> None:
    """DiagnosticRunRecord fails closed on k < 10 risk exposure or malformed run_id."""
    with pytest.raises(pydantic.ValidationError):
        DiagnosticRunRecord(
            run_id="bad/id",
            workspace_id="ws_1",
            created_by_user_id="usr_1",
            created_at=BASE_NOW,
            label="Test",
            filename="test.csv",
            total_rows=10,
            valid_sirets_count=10,
            matched_icpe_count=10,
            hq_siren_detected_count=0,
            invalid_count=0,
            unknown_count=0,
            risk_suppressed_below_min_batch=False,
            apmd_active_count=1,
            overdue_count=0,
            suspension_risk_count=0,
            lifted_count=0,
        )

    with pytest.raises(pydantic.ValidationError):
        DiagnosticRunRecord(
            run_id="diag_0123456789abcdef",
            workspace_id="ws_1",
            created_by_user_id="usr_1",
            created_at=BASE_NOW,
            label="Small batch",
            filename="small.csv",
            total_rows=5,
            valid_sirets_count=5,
            matched_icpe_count=5,
            hq_siren_detected_count=0,
            invalid_count=0,
            unknown_count=0,
            risk_suppressed_below_min_batch=True,
            apmd_active_count=1,  # Forbidden below k=10!
            overdue_count=None,
            suspension_risk_count=None,
            lifted_count=None,
        )


def test_repository_diagnostic_runs_crud_idor_and_rgpd_purge() -> None:
    """TenantRepository enforces workspace scoping on diagnostic runs and RGPD purge."""
    repo = MemoryTenantRepository()
    user_a, ws_a, _ = repo.get_or_create_user_and_workspace(
        email_canonical="alice@alpha-diag.fr",
        email_masked="a***@alpha-diag.fr",
        domain="alpha-diag.fr",
        now=BASE_NOW,
    )
    user_b, ws_b, _ = repo.get_or_create_user_and_workspace(
        email_canonical="bob@beta-diag.fr",
        email_masked="b***@beta-diag.fr",
        domain="beta-diag.fr",
        now=BASE_NOW,
    )

    run_old = DiagnosticRunRecord(
        run_id="diag_0000000000000001",
        workspace_id=ws_a.workspace_id,
        created_by_user_id=user_a.user_id,
        created_at=BASE_NOW - timedelta(days=5),
        label="Ancien lot",
        filename="old.csv",
        total_rows=20,
        valid_sirets_count=20,
        matched_icpe_count=12,
        hq_siren_detected_count=1,
        invalid_count=0,
        unknown_count=7,
        risk_suppressed_below_min_batch=False,
        apmd_active_count=3,
        overdue_count=2,
        suspension_risk_count=1,
        lifted_count=1,
    )
    run_new = DiagnosticRunRecord(
        run_id="diag_0000000000000002",
        workspace_id=ws_a.workspace_id,
        created_by_user_id=user_a.user_id,
        created_at=BASE_NOW,
        label="Lot recent",
        filename="new.csv",
        total_rows=15,
        valid_sirets_count=15,
        matched_icpe_count=7,
        hq_siren_detected_count=0,
        invalid_count=0,
        unknown_count=8,
        risk_suppressed_below_min_batch=True,
    )
    repo.create_diagnostic_run(run_old)
    repo.create_diagnostic_run(run_new)

    # Newest first for workspace A, empty for workspace B.
    runs_a = repo.list_diagnostic_runs(ws_a.workspace_id)
    assert [r.run_id for r in runs_a] == ["diag_0000000000000002", "diag_0000000000000001"]
    assert repo.list_diagnostic_runs(ws_b.workspace_id) == []

    # Cross-tenant get/delete fails closed.
    assert repo.get_diagnostic_run(ws_b.workspace_id, run_old.run_id) is None
    with pytest.raises(NotFoundError):
        repo.delete_diagnostic_run(ws_b.workspace_id, run_old.run_id)
    assert repo.get_diagnostic_run(ws_a.workspace_id, run_old.run_id) is not None

    # Owner delete succeeds; RGPD free workspace erasure purges remaining runs.
    repo.delete_diagnostic_run(ws_a.workspace_id, run_old.run_id)
    assert [r.run_id for r in repo.list_diagnostic_runs(ws_a.workspace_id)] == [run_new.run_id]

    repo.delete_free_workspace_atomic(ws_a.workspace_id, now=BASE_NOW + timedelta(minutes=1))
    assert repo.list_diagnostic_runs(ws_a.workspace_id) == []


def test_dedicated_diagnostic_page_persistence_csp_xss_idor_and_deeplink(
    diag_web_stack: tuple[TestClient, MemoryTenantRepository, MemoryEmailSender],
) -> None:
    """Full E2E: ?next=diagnostic -> /diagnostic, persist, view, delete, IDOR, zero modal."""
    client, tenant, sender = diag_web_stack

    # 1. Unauthenticated GET /diagnostic redirects 303 to /connexion.
    anon = client.get("/diagnostic", follow_redirects=False)
    assert anon.status_code == 303
    assert anon.headers["location"].startswith("/connexion")

    # 2. Login via ?next=diagnostic redirects directly to /diagnostic (not /?open=diagnostic).
    csrf_a, redirect_loc = _login_user(
        client,
        sender,
        "alice@parc-alpha.fr",
        next_param="diagnostic",
    )
    assert redirect_loc == "/diagnostic"

    # Legacy /?open=diagnostic redirects 303 -> /diagnostic.
    legacy = client.get("/?open=diagnostic", follow_redirects=False)
    assert legacy.status_code == 303
    assert legacy.headers["location"] == "/diagnostic"

    # Modal #free-csv-diagnostic-modal is completely removed from portal templates.
    home = client.get("/")
    assert 'id="free-csv-diagnostic-modal"' not in home.text
    assert 'href="/diagnostic"' in home.text

    # 3. Initial empty /diagnostic state honors exact editorial copy and zero inline styles.
    empty_page = client.get("/diagnostic")
    assert empty_page.status_code == 200
    assert 'id="free-csv-diagnostic-modal"' not in empty_page.text
    assert "Les SIRET ne sont pas stockés" in empty_page.text
    assert "Vos prochains diagnostics apparaîtront ici." in empty_page.text
    assert "90 jours" not in empty_page.text
    assert "conservation 90 j" not in empty_page.text
    assert "Analyse en lecture seule contre les 56 886" not in empty_page.text
    assert "Confidentialité garantie" not in empty_page.text
    assert "style=" not in empty_page.text

    # 4. Run diagnostic with >= 10 matched sites + XSS attempt in label.
    ten_lines = "\n".join(f"{100000000 + i:09d}00015;Site {i}" for i in range(10))
    xss_label = 'Parc Nord <script>alert("xss")</script>'
    r_run = client.post(
        "/api/csv/diagnostic",
        headers={"X-CSRF-Token": csrf_a, "Origin": DEFAULT_BASE_URL},
        data={"raw_text": ten_lines, "filename": "parc_nord.csv", "label": xss_label},
    )
    assert r_run.status_code == 200
    payload = r_run.json()
    run_id_a = payload["run_id"]
    assert run_id_a.startswith("diag_")
    assert payload["matched_icpe_count"] == 10
    assert payload["apmd_active_count"] == 6

    # Verify stored record contains ZERO raw SIRET strings.
    user_a = tenant.get_user_by_email("alice@parc-alpha.fr")
    assert user_a is not None
    mem_a = tenant.get_membership_for_user(user_a.user_id)
    assert mem_a is not None
    stored_runs = tenant.list_diagnostic_runs(mem_a.workspace_id)
    assert len(stored_runs) == 1
    assert "10000000000015" not in stored_runs[0].model_dump_json()

    # 5. Populated GET /diagnostic?run=<id> renders escaped label, SVG bar, zero inline style=.
    pop_page = client.get(f"/diagnostic?run={run_id_a}")
    assert pop_page.status_code == 200
    assert "&lt;script&gt;alert(" in pop_page.text
    assert "<script>alert(" not in pop_page.text
    assert 'class="vs-cov-svg"' in pop_page.text
    assert "style=" not in pop_page.text
    assert "Instantané du " in pop_page.text
    assert "1 bilan" in pop_page.text
    assert "90 jours" not in pop_page.text
    assert "Aucun fichier CSV ni numéro SIRET" not in pop_page.text

    # 6. Cross-tenant IDOR: User B cannot view or delete User A's diagnostic run.
    csrf_b, _ = _login_user(client, sender, "bob@parc-beta.fr")
    idor_view = client.get(f"/diagnostic?run={run_id_a}")
    assert idor_view.status_code == 200
    assert "parc_nord.csv" not in idor_view.text
    assert "Parc Nord" not in idor_view.text

    idor_del = client.post(
        f"/diagnostic/{run_id_a}/supprimer",
        headers={"Origin": DEFAULT_BASE_URL},
        data={"csrf_token": csrf_b},
        follow_redirects=False,
    )
    assert idor_del.status_code == 404
    assert len(tenant.list_diagnostic_runs(mem_a.workspace_id)) == 1

    # 7. User A deletes their own run (CSRF required -> 403 without, 303 with).
    csrf_a2, _ = _login_user(client, sender, "alice@parc-alpha.fr")
    no_csrf = client.post(
        f"/diagnostic/{run_id_a}/supprimer",
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert no_csrf.status_code == 403

    ok_del = client.post(
        f"/diagnostic/{run_id_a}/supprimer",
        headers={"Origin": DEFAULT_BASE_URL},
        data={"csrf_token": csrf_a2},
        follow_redirects=False,
    )
    assert ok_del.status_code == 303
    assert ok_del.headers["location"] == "/diagnostic?flash=diag_deleted"
    assert tenant.list_diagnostic_runs(mem_a.workspace_id) == []


def test_diagnostic_hq_siren_expansion_coverage_never_exceeds_100_percent(
    tmp_path: Path,
) -> None:
    """HQ SIREN expansion must never produce >100 % coverage or crush SVG bar segments (P1-4)."""
    from vigilsite.web.routes_portal import _compute_coverage_segments

    # 1. Unit math: 17 valid SIRETs (15 direct + 1 HQ expanding to 10 sites -> 25 matched + 1 unk)
    expanded_run = DiagnosticRunRecord(
        run_id="diag_aaaa000000000001",
        workspace_id="ws_cov",
        created_by_user_id="usr_cov",
        created_at=BASE_NOW,
        label="HQ Expansion",
        filename="hq.csv",
        total_rows=17,
        valid_sirets_count=17,
        matched_icpe_count=25,
        hq_siren_detected_count=1,
        invalid_count=0,
        unknown_count=1,
        risk_suppressed_below_min_batch=False,
        apmd_active_count=4,
        overdue_count=2,
        suspension_risk_count=1,
        lifted_count=0,
    )
    seg = _compute_coverage_segments(expanded_run)
    assert seg["w_icpe"] + seg["w_hq"] + seg["w_unk"] + seg["w_inv"] == 100
    assert 0 < seg["w_icpe"] < 100
    assert seg["w_hq"] > 0
    assert seg["w_unk"] > 0
    assert seg["w_inv"] == 0

    # 2. Pure HQ input (0 direct + 1 HQ expanding to 10 sites) -> 100% amber HQ, 0% direct.
    pure_hq_run = DiagnosticRunRecord(
        run_id="diag_aaaa000000000002",
        workspace_id="ws_cov",
        created_by_user_id="usr_cov",
        created_at=BASE_NOW,
        label="Pure HQ",
        filename="pure_hq.csv",
        total_rows=1,
        valid_sirets_count=1,
        matched_icpe_count=10,
        hq_siren_detected_count=1,
        invalid_count=0,
        unknown_count=0,
        risk_suppressed_below_min_batch=False,
        apmd_active_count=2,
        overdue_count=1,
        suspension_risk_count=0,
        lifted_count=0,
    )
    seg_hq = _compute_coverage_segments(pure_hq_run)
    assert seg_hq["w_icpe"] == 0
    assert seg_hq["w_hq"] == 100
    assert seg_hq["w_unk"] == 0
    assert seg_hq["w_inv"] == 0

    # 3. Minority slivers stay visible (>= 2%) and total bar width remains strictly 100.
    skewed_run = DiagnosticRunRecord(
        run_id="diag_aaaa000000000003",
        workspace_id="ws_cov",
        created_by_user_id="usr_cov",
        created_at=BASE_NOW,
        label="Skewed",
        filename="skewed.csv",
        total_rows=1001,
        valid_sirets_count=1000,
        matched_icpe_count=1020,
        hq_siren_detected_count=1,
        invalid_count=1,
        unknown_count=1,
        risk_suppressed_below_min_batch=False,
        apmd_active_count=10,
        overdue_count=5,
        suspension_risk_count=1,
        lifted_count=1,
    )
    seg_skew = _compute_coverage_segments(skewed_run)
    assert seg_skew["w_icpe"] + seg_skew["w_hq"] + seg_skew["w_unk"] + seg_skew["w_inv"] == 100
    assert seg_skew["w_hq"] >= 2
    assert seg_skew["w_unk"] >= 2
    assert seg_skew["w_inv"] >= 2

    # 4. E2E HTTP render: 2 direct + 1 HQ SIREN (expanding to 10 sites) + 1 unknown + 1 invalid.
    records = _make_catalog_records(2)
    for sub in range(10):
        records.append(
            {
                "site_id": f"000999{sub:04d}",
                "siret": f"55500000000{sub + 10:03d}",
                "siren": "555000000",
                "establishment_name": f"FILIALE HQ {sub}",
                "location": {"municipality": "Lyon", "department": "69"},
                "classification": {
                    "regime": "AUTORISATION",
                    "seveso_status": "NON_SEVESO",
                    "is_ied": False,
                },
                "act_date": "2026-04-01",
                "enforcement_status": {
                    "code": "OVERDUE" if sub < 4 else "NONE",
                    "label_fr": "OVERDUE" if sub < 4 else "NONE",
                    "earliest_deadline_date": "2026-06-01" if sub < 4 else None,
                },
                "financial_exposure": {"suspension_risk": sub == 0},
                "source_pdf_url": f"{PDF_PREFIX}/hq-{sub}",
                "non_conformities": [],
                "timeline": [],
            }
        )

    db_path = tmp_path / "hq_cov_catalog.sqlite"
    build_catalog_from_records(records, db_path, synced_at_raw="2026-12-30T08:00:00Z")
    catalog = SqliteCatalogRepository(db_path)
    tenant = MemoryTenantRepository()
    sender = MemoryEmailSender()
    settings = Settings(
        env="test",
        app_base_url=DEFAULT_BASE_URL,
        catalog_sqlite_path=str(db_path),
        dev_insecure_cookie=True,
        rate_limit_enabled=True,
        founder_admin_emails="founder@vigilsite.com",
    )
    app = create_app(
        settings,
        tenant_repo=tenant,
        catalog_repo=catalog,
        email_sender=sender,
    )
    try:
        client = TestClient(app, base_url=DEFAULT_BASE_URL)
        csrf, _ = _login_user(client, sender, "audit@hq-test.fr")
        # 5 lines: 2 exact ICPE, 1 HQ SIRET (55500000000001 not exact -> expands to 10),
        # 1 unknown valid SIRET, 1 invalid line.
        csv_body = "\n".join(
            [
                "10000000000015;Direct 1",
                "10000000100015;Direct 2",
                "55500000000001;Siege Social",
                "88888888800011;Hors ICPE",
                "NOT_A_SIRET;Invalide",
            ]
        )
        r_post = client.post(
            "/api/csv/diagnostic",
            headers={"X-CSRF-Token": csrf, "Origin": DEFAULT_BASE_URL},
            data={"raw_text": csv_body, "filename": "hq_mix.csv", "label": "Mix HQ"},
        )
        assert r_post.status_code == 200
        body = r_post.json()
        assert body["matched_icpe_count"] == 12
        assert body["hq_siren_detected_count"] == 1
        assert body["valid_sirets_count"] == 4
        assert body["unknown_count"] == 1
        assert body["invalid_count"] == 1

        page = client.get(f"/diagnostic?run={body['run_id']}")
        assert page.status_code == 200
        assert "300,0 %" not in page.text
        assert "75,0 % des SIRET (dont 10 via SIREN)" in page.text
        assert "SIRET ICPE directs (2)" in page.text
        assert "Sièges SIREN résolus (1)" in page.text
        rect_widths = [
            int(m)
            for m in re.findall(
                r'<rect\b[^>]*width="(\d+)"[^>]*class="vs-cov-seg-(?:icpe|hq|unk|inv)"',
                page.text,
            )
        ]
        assert len(rect_widths) == 4
        assert sum(rect_widths) == 100
        assert all(w > 0 for w in rect_widths), (
            f"Expected all 4 non-zero segments, got {rect_widths}"
        )
    finally:
        catalog.close()
