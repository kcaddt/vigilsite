"""TDD test suite for P0-7, P1-1, P1-3/4, P1-6/7/9/11/12, and P2-1/4 remediation.

Covers:
- P0-7: Free-tier 5-SIRET watchlist bypass closure (search masking, unwatched
  dossier 303 redirect, unwatched PDF 403 prior to GCS read, safe return_to).
- P1-1: Locked Scenario R pricing (Essentiel 75/90 EUR, 900/yr J+90 qualified,
  Portfolio +50/+60 EUR packs, Portfolio default recommendation, pilot_60d,
  paid downgrade inline rejection).
- P1-9 & P1-7: Free read-only aggregate CSV diagnostic with k >= 10 anti-oracle
  guard, 5/24h rate limit, 512 KiB cap, and SIREN HQ duplicate filtering.
- P1-6, P1-7, P1-11, P1-12, P2-1, P2-4: French portfolio search & CSV labels,
  inline ValidationError preservation on /offres & /connecteurs, OpenAPI preview
  alignment, /echeances flash, zero instant email on SIGNUP_PRO & founder
  exclusion, /connexion source attribution + resend context, admin overview
  active-only recent workspaces, admin filter preservation & ws_update_error
  redirect, and French DD/MM/YYYY deterministic summaries + timeline disambiguation.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pydantic
import pytest
from fastapi.testclient import TestClient

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.config import Settings
from vigilsite.domain.models import (
    CatalogSearchHit,
    FreeCsvDiagnosticReport,
    SiteDossier,
    User,
    Workspace,
    compute_pdf_doc_id,
)
from vigilsite.domain.tiers import TIER_SPECS, get_tier_spec
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository
from vigilsite.security.rate_limit import SlidingWindowRateLimiter
from vigilsite.services.admin_service import AdminService
from vigilsite.services.auth_service import AuthService
from vigilsite.services.csv_import_service import (
    MAX_DIAGNOSTIC_CSV_BYTES,
    MIN_FREE_DIAGNOSTIC_MATCHED_SITES,
    CsvImportService,
)
from vigilsite.services.email_sender import MemoryEmailSender
from vigilsite.services.portfolio_service import PortfolioService
from vigilsite.web.app import create_app

from .test_quotas_and_swaps import FakeCatalogRepository, FakeTenantRepository

BASE_NOW = datetime(2026, 12, 29, 9, 0, 0, tzinfo=UTC)
REF_DATE = date(2026, 12, 29)
DEFAULT_BASE_URL = "http://127.0.0.1:8000"
PDF_PREFIX = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"

META_CSRF_RE = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')
INPUT_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


class _SpyPdfBlob:
    """Fake GCS blob that records whether download was ever attempted."""

    def __init__(self, payload: bytes, counter: list[str], name: str) -> None:
        self._payload = payload
        self.size = len(payload)
        self._counter = counter
        self._name = name

    def reload(self) -> None:
        self._counter.append(f"reload:{self._name}")

    def download_to_file(self, file_obj: Any) -> None:
        self._counter.append(f"download:{self._name}")
        file_obj.write(self._payload)


class _SpyPdfBucket:
    def __init__(self, blobs: dict[str, bytes], counter: list[str]) -> None:
        self._blobs = blobs
        self._counter = counter

    def blob(self, name: str) -> _SpyPdfBlob:
        self._counter.append(f"blob:{name}")
        if name not in self._blobs:
            raise FileNotFoundError(name)
        return _SpyPdfBlob(self._blobs[name], self._counter, name)


class _SpyPdfStorageClient:
    def __init__(self, bucket_name: str, blobs: dict[str, bytes]) -> None:
        self.calls: list[str] = []
        self._buckets = {bucket_name: _SpyPdfBucket(blobs, self.calls)}

    def bucket(self, name: str) -> _SpyPdfBucket:
        self.calls.append(f"bucket:{name}")
        return self._buckets[name]


def _extract_input_csrf(html_body: str) -> str:
    match = INPUT_CSRF_RE.search(html_body)
    assert match is not None
    return match.group(1)


def _extract_meta_csrf(html_body: str) -> str:
    match = META_CSRF_RE.search(html_body)
    if match is not None:
        return match.group(1)
    return _extract_input_csrf(html_body)


def _extract_magic_token(sender: MemoryEmailSender, recipient: str) -> str:
    target = recipient.strip().lower()
    for msg in reversed(sender.messages):
        if msg.kind == "magic_link" and target in msg.to_emails:
            assert msg.magic_link_url is not None
            qs = parse_qs(urlsplit(msg.magic_link_url).query)
            return qs["t"][0]
    raise AssertionError(f"No magic link email found for {recipient}.")


def _login_client(
    client: TestClient,
    sender: MemoryEmailSender,
    email: str,
    *,
    source: str | None = None,
) -> str:
    params = {"source": source} if source is not None else None
    get_resp = client.get("/connexion", params=params)
    assert get_resp.status_code == 200
    anon_csrf = _extract_input_csrf(get_resp.text)

    post_data: dict[str, str] = {"csrf_token": anon_csrf, "email": email}
    if source is not None:
        post_data["source"] = source
    post_resp = client.post("/connexion", data=post_data)
    assert post_resp.status_code == 200

    raw_token = _extract_magic_token(sender, email)
    vget = client.get("/auth/verify", params={"t": raw_token})
    assert vget.status_code == 200
    vpost = client.post(
        "/auth/verify",
        data={"csrf_token": _extract_input_csrf(vget.text), "token": raw_token},
        follow_redirects=False,
    )
    assert vpost.status_code == 303

    home = client.get("/")
    assert home.status_code == 200
    return _extract_meta_csrf(home.text)


def _build_rich_records(count: int = 14) -> tuple[list[dict[str, Any]], dict[str, str], str, str]:
    """Generate ``count`` ICPE records with varied enforcement statuses and 1 mirrored PDF."""
    url_0 = f"{PDF_PREFIX}/site_0.pdf"
    doc_id_0 = compute_pdf_doc_id(url_0)
    obj_0 = f"pdfs/apmd/2026/{hashlib.sha256(url_0.encode()).hexdigest()}.pdf"
    pdf_index = {url_0: obj_0}

    statuses = [
        ("OVERDUE", "Échéance dépassée", "2026-10-01", True, "FIRE_SAFETY_SPRINKLER"),
        ("OPEN", "En cours", "2027-03-15", False, "RETENTION_CONTAINMENT"),
        ("SANCTIONED", "Sanction publiée", "2026-11-01", True, "AIR_EMISSIONS_VLE"),
        ("LIFTED", "Levée publiée", None, False, "WASTE_MANAGEMENT"),
        ("NONE", "Aucune APMD publiée", None, False, ""),
    ]

    records: list[dict[str, Any]] = []
    for idx in range(count):
        status_code, status_label, deadline, susp, cat = statuses[idx % len(statuses)]
        site_id = f"0009000{idx:03d}"
        siren = f"{100000000 + idx:09d}"
        siret = f"{siren}00015"
        rec: dict[str, Any] = {
            "site_id": site_id,
            "siret": siret,
            "siren": siren,
            "establishment_name": f"USINE TEST {idx:02d}",
            "location": {"municipality": "Lille", "department": "59"},
            "classification": {
                "regime": "AUTORISATION" if idx % 2 == 0 else "ENREGISTREMENT",
                "seveso_status": "SEUIL_HAUT" if idx == 0 else "NON_SEVESO",
                "is_ied": idx % 2 == 0,
            },
            "act_date": "2026-06-15" if status_code != "NONE" else None,
            "enforcement_status": {
                "code": status_code,
                "label_fr": status_label,
                "earliest_deadline_date": deadline,
                "lifted_date": "2026-09-20" if status_code == "LIFTED" else None,
                "sanction_date": "2026-11-10" if status_code == "SANCTIONED" else None,
            },
            "financial_exposure": {"suspension_risk": susp},
            "source_pdf_url": url_0
            if idx == 0
            else (f"{PDF_PREFIX}/site_{idx}.pdf" if cat else None),
            "source_pdf_pages": 4 if cat else None,
            "source_pdf_is_scanned": bool(cat),
            "non_conformities": (
                [
                    {
                        "category": cat,
                        "severity": "MAJOR",
                        "summary": f"Prescription {idx} incendie",
                        "compliance_deadline_date": deadline,
                        "source_pdf_page": 2,
                    }
                ]
                if cat
                else []
            ),
            "timeline": (
                [
                    {
                        "date": "2026-06-15",
                        "act_type": "APMD_FORMAL_NOTICE",
                        "title": "Arrêté de mise en demeure",
                        "source_pdf_url": url_0,
                    },
                    {
                        "date": "2026-06-15",
                        "act_type": "APMD_FORMAL_NOTICE",
                        "title": "Arrêté de mise en demeure",
                        "source_pdf_url": url_0,
                    },
                    {
                        "date": "2026-05-10",
                        "act_type": "INSPECTION_REPORT",
                        "title": "Rapport d'inspection",
                        "source_pdf_url": f"{PDF_PREFIX}/insp_a.pdf",
                    },
                    {
                        "date": "2026-05-10",
                        "act_type": "INSPECTION_REPORT",
                        "title": "Rapport d'inspection",
                        "source_pdf_url": f"{PDF_PREFIX}/insp_b.pdf",
                    },
                ]
                if idx == 0
                else []
            ),
        }
        records.append(rec)
    return records, pdf_index, doc_id_0, obj_0


@pytest.fixture
def web_stack(
    tmp_path: Path,
) -> Iterator[
    tuple[
        TestClient,
        MemoryTenantRepository,
        MemoryEmailSender,
        SqliteCatalogRepository,
        _SpyPdfStorageClient,
        str,
    ]
]:
    records, pdf_index, doc_id_0, obj_0 = _build_rich_records(14)
    db_path = tmp_path / "p0_test.sqlite"
    build_catalog_from_records(records, db_path, pdf_index=pdf_index)
    catalog_repo = SqliteCatalogRepository(db_path)
    tenant_repo = MemoryTenantRepository()
    email_sender = MemoryEmailSender()
    spy_gcs = _SpyPdfStorageClient("vigilsite-lakehouse", {obj_0: b"%PDF-1.7\nok\n%%EOF\n"})
    settings = Settings(
        env="test",
        app_base_url=DEFAULT_BASE_URL,
        founder_admin_emails="founder@vigilsite.com",
        dev_insecure_cookie=True,
        catalog_gcs_bucket="vigilsite-lakehouse",
        rate_limit_enabled=True,
    )
    app = create_app(
        settings,
        tenant_repo=tenant_repo,
        catalog_repo=catalog_repo,
        email_sender=email_sender,
        rate_limiter=SlidingWindowRateLimiter(enabled=True),
        pdf_storage_client=spy_gcs,
    )
    client = TestClient(app, base_url=DEFAULT_BASE_URL)
    try:
        yield client, tenant_repo, email_sender, catalog_repo, spy_gcs, doc_id_0
    finally:
        catalog_repo.close()


# ---------------------------------------------------------------------------
# 1. P0-7: Close Free-Tier 5-SIRET Watchlist Bypass
# ---------------------------------------------------------------------------


def test_p0_7_catalog_search_masks_unwatched_sites_and_hq_suggestions(
    web_stack: tuple[Any, ...],
) -> None:
    """Unwatched search hits and HQ suggestions strip enforcement fields & set status_masked."""
    client, _, sender, _, _, _ = web_stack
    csrf = _login_client(client, sender, "analyst@mask-corp.fr")

    # Search unwatched OVERDUE site 0009000000 directly -> masked!
    resp = client.get("/api/catalog/search", params={"q": "10000000000015"})
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["results"]) == 1
    hit = data["results"][0]
    assert hit["is_watched"] is False
    assert hit["status_masked"] is True
    site = hit["site"]
    assert site["status_code"] == "NONE"
    assert site["status_label"] == ""
    assert site["primary_category"] == ""
    assert site["deadline_date"] is None
    assert site["suspension_risk"] is False
    assert site["pdf_url"] is None
    assert site["pdf_doc_id"] is None
    assert site["act_date"] is None
    # Non-sensitive identification metadata stays visible.
    assert site["name"] == "USINE TEST 00"
    assert site["siret"] == "10000000000015"
    assert site["regime"] == "AUTORISATION"

    # HQ SIREN fallback for unwatched site also masks status fields!
    hq_resp = client.get("/api/catalog/search", params={"q": "10000000099999"})
    assert hq_resp.status_code == 200
    hq_data = hq_resp.json()
    assert hq_data["hq_siren"] == "100000000"
    assert len(hq_data["hq_suggestions"]) == 1
    hq_hit = hq_data["hq_suggestions"][0]
    assert hq_hit["is_watched"] is False
    assert hq_hit["status_masked"] is True
    assert hq_hit["site"]["status_code"] == "NONE"
    assert hq_hit["site"]["pdf_url"] is None

    # After adding site to watchlist -> full enforcement fields visible, status_masked=False!
    add = client.post(
        "/watchlist/add",
        data={"csrf_token": csrf, "site_id": "0009000000"},
        follow_redirects=False,
    )
    assert add.status_code == 303

    watched_resp = client.get("/api/catalog/search", params={"q": "10000000000015"})
    assert watched_resp.status_code == 200
    watched_hit = watched_resp.json()["results"][0]
    assert watched_hit["is_watched"] is True
    assert watched_hit["status_masked"] is False
    assert watched_hit["site"]["status_code"] == "OVERDUE"
    assert watched_hit["site"]["primary_category"] == "FIRE_SAFETY_SPRINKLER"
    assert watched_hit["site"]["suspension_risk"] is True
    assert watched_hit["site"]["pdf_doc_id"] is not None


def test_p0_7_unwatched_dossier_redirects_and_unwatched_pdf_returns_403_before_gcs(
    web_stack: tuple[Any, ...],
) -> None:
    """Unwatched /dossier/{id} redirects 303 with zero data; unwatched PDF returns 403 pre-GCS."""
    client, _, sender, _, spy_gcs, doc_id_0 = web_stack
    csrf = _login_client(client, sender, "bypass@check-corp.fr")

    # Unwatched dossier -> 303 redirect with zero APMD/motif/PDF HTML!
    unwatched_dossier = client.get("/dossier/0009000000", follow_redirects=False)
    assert unwatched_dossier.status_code == 303
    assert unwatched_dossier.headers["location"] == "/?flash=dossier_watch_required"
    assert "FIRE_SAFETY_SPRINKLER" not in unwatched_dossier.text
    assert "Prescription 0" not in unwatched_dossier.text

    # Unwatched PDF -> 403 Forbidden BEFORE any GCS call!
    unwatched_pdf = client.get(f"/dossier/0009000000/pdf/{doc_id_0}", follow_redirects=False)
    assert unwatched_pdf.status_code == 403
    assert spy_gcs.calls == []

    # Watch the site -> dossier 200 and PDF 200!
    assert (
        client.post(
            "/watchlist/add",
            data={"csrf_token": csrf, "site_id": "0009000000"},
            follow_redirects=False,
        ).status_code
        == 303
    )

    watched_dossier = client.get("/dossier/0009000000", params={"return_to": "/echeances"})
    assert watched_dossier.status_code == 200
    assert "USINE TEST 00" in watched_dossier.text

    # Open-redirect payload on return_to is safely ignored.
    bad_return = client.get("/dossier/0009000000", params={"return_to": "https://evil.com"})
    assert bad_return.status_code == 200
    assert "https://evil.com" not in bad_return.text

    watched_pdf = client.get(f"/dossier/0009000000/pdf/{doc_id_0}")
    assert watched_pdf.status_code == 200
    assert watched_pdf.content.startswith(b"%PDF-1.7")
    assert len(spy_gcs.calls) > 0


# ---------------------------------------------------------------------------
# 2. P1-1: Scenario R Pricing Recalibration & /offres Rules
# ---------------------------------------------------------------------------


def test_p1_1_scenario_r_essentiel_and_portfolio_pricing_specs() -> None:
    """Essentiel is 75/90 EUR (900/yr, J+90 qualified); Portfolio pack is 50/60 EUR."""
    ess = get_tier_spec("essentiel")
    assert ess.monthly_eur_ht == 90
    assert ess.annual_monthly_equiv_eur_ht == 75
    assert ess.annual_total_eur_ht == 900
    assert ess.annual_savings_eur_ht == 180
    assert ess.default_gate_j90_qualified is True

    port = get_tier_spec("portfolio")
    assert port.addon_pack_monthly_eur_ht == 50
    assert port.addon_pack_monthly_billing_eur_ht == 60
    assert TIER_SPECS["free"].addon_pack_monthly_billing_eur_ht is None


def test_p1_1_quota_80pct_and_offres_recommend_portfolio_accept_pilot_and_block_downgrade(
    web_stack: tuple[Any, ...],
) -> None:
    """QUOTA_80PCT suggests portfolio; /offres accepts pilot_60d and blocks paid downgrades."""
    client, tenant_repo, sender, _, _, _ = web_stack
    csrf = _login_client(client, sender, "buyer@pricing-corp.fr")

    # Adding 4/5 sites triggers QUOTA_80PCT with suggested_tier="portfolio".
    for idx in range(4):
        assert (
            client.post(
                "/watchlist/add",
                data={"csrf_token": csrf, "site_id": f"0009000{idx:03d}"},
                follow_redirects=False,
            ).status_code
            == 303
        )
    quota_reqs = tenant_repo.list_canary_requests(event_type="QUOTA_80PCT")
    assert len(quota_reqs) == 1
    assert quota_reqs[0].suggested_tier == "portfolio"

    # pilot_60d accepted on POST /offres -> UPGRADE_REQUEST suggested_tier="portfolio".
    pilot_resp = client.post(
        "/offres",
        data={
            "csrf_token": csrf,
            "tier": "pilot_60d",
            "volume": "25_100",
            "need": "quota_extension",
            "billing": "annual",
            "context_note": "Cadrage pilote 60 jours sur 60 entrepots",
        },
        follow_redirects=False,
    )
    assert pilot_resp.status_code == 303
    assert pilot_resp.headers["location"] == "/offres?flash=upgrade_req_ok"
    upgrades = tenant_repo.list_canary_requests(event_type="UPGRADE_REQUEST")
    assert len(upgrades) == 1
    assert upgrades[0].suggested_tier == "portfolio"
    assert "pilote dédié 60 jours" in upgrades[0].payload_summary.lower()

    # Upgrade workspace to enterprise -> attempting downgrade to essentiel renders 400 inline!
    user = tenant_repo.get_user_by_email("buyer@pricing-corp.fr")
    assert user is not None
    mem = tenant_repo.get_membership_for_user(user.user_id)
    assert mem is not None
    tenant_repo.admin_update_workspace(
        mem.workspace_id,
        tier="enterprise",
        siret_limit=500,
        member_limit=15,
        status="active",
        gate_j90_qualified=True,
        internal_note="",
        members=None,
        now=BASE_NOW,
    )

    downgrade_resp = client.post(
        "/offres",
        data={
            "csrf_token": csrf,
            "tier": "essentiel",
            "volume": "6_25",
            "need": "quota_extension",
            "billing": "monthly",
            "context_note": "Note conservee en cas erreur",
        },
        follow_redirects=False,
    )
    assert downgrade_resp.status_code == 400
    assert "Erreur 400" not in downgrade_resp.text
    assert 'id="extension-form-error"' in downgrade_resp.text
    assert "Note conservee en cas erreur" in downgrade_resp.text
    assert len(tenant_repo.list_canary_requests(event_type="UPGRADE_REQUEST")) == 1

    # Submitting a 14-digit SIRET on /offres or /connecteurs re-renders form inline (400).
    siret_offres = client.post(
        "/offres",
        data={
            "csrf_token": csrf,
            "tier": "oem",
            "volume": "oem_france",
            "need": "oem_redistribution",
            "billing": "annual",
            "context_note": "Verifier 10000000000015 merci",
        },
        follow_redirects=False,
    )
    assert siret_offres.status_code == 400
    assert "Erreur 400" not in siret_offres.text
    assert 'id="extension-form-error"' in siret_offres.text
    assert "Verifier 10000000000015 merci" in siret_offres.text

    siret_conn = client.post(
        "/connecteurs",
        data={
            "csrf_token": csrf,
            "mode": "rest_api",
            "volume": "250_500",
            "tool_note": "Mon site 10000000000015",
        },
        follow_redirects=False,
    )
    assert siret_conn.status_code == 400
    assert "Erreur 400" not in siret_conn.text
    assert 'id="connectors-form-error"' in siret_conn.text
    assert "Mon site 10000000000015" in siret_conn.text


# ---------------------------------------------------------------------------
# 3. P1-9 & P1-7: Free CSV Aggregate Diagnostic (k >= 10 Anti-Oracle) & HQ Dedup
# ---------------------------------------------------------------------------


def test_p1_9_free_csv_diagnostic_model_enforces_k_anonymity_invariant() -> None:
    """FreeCsvDiagnosticReport rejects exposed risk counts when matched_icpe_count < 10."""
    with pytest.raises(pydantic.ValidationError):
        FreeCsvDiagnosticReport(
            filename="small.csv",
            total_rows=5,
            valid_sirets_count=5,
            matched_icpe_count=5,
            hq_siren_detected_count=0,
            invalid_count=0,
            unknown_count=0,
            risk_suppressed_below_min_batch=False,
            apmd_active_count=2,
        )

    hit = CatalogSearchHit(
        site=SiteDossier(site_id="0009000000", name="Test"),
        is_watched=False,
        status_masked=True,
    )
    assert hit.status_masked is True


def test_p1_9_free_csv_diagnostic_route_k_anonymity_rate_limit_and_zero_per_row_leak(
    web_stack: tuple[Any, ...],
) -> None:
    """POST /api/csv/diagnostic suppresses risk below k=10, reveals aggregate >=10, limits 5/24h."""
    assert MIN_FREE_DIAGNOSTIC_MATCHED_SITES == 10
    client, tenant_repo, sender, _, _, _ = web_stack

    # Unauthenticated -> 401.
    assert (
        client.post("/api/csv/diagnostic", data={"raw_text": "10000000000015\n"}).status_code == 401
    )

    csrf = _login_client(client, sender, "free-diag@corp-diag.fr")
    user = tenant_repo.get_user_by_email("free-diag@corp-diag.fr")
    assert user is not None
    mem = tenant_repo.get_membership_for_user(user.user_id)
    assert mem is not None
    ws_id = mem.workspace_id

    # Missing CSRF -> 403.
    assert (
        client.post("/api/csv/diagnostic", data={"raw_text": "10000000000015\n"}).status_code == 403
    )

    # 1. Anti-oracle: repeating 1 SIRET 12 times still yields matched_icpe_count=1 -> suppressed!
    repeated_text = "\n".join(["10000000000015"] * 12)
    r1 = client.post(
        "/api/csv/diagnostic",
        headers={"X-CSRF-Token": csrf},
        data={"raw_text": repeated_text, "filename": "repeat.csv"},
    )
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["matched_icpe_count"] == 1
    assert body1["risk_suppressed_below_min_batch"] is True
    assert body1["apmd_active_count"] is None
    assert body1["overdue_count"] is None
    assert body1["suspension_risk_count"] is None
    assert body1["lifted_count"] is None
    assert "rows" not in body1
    assert "10000000000015" not in r1.text
    assert "USINE TEST" not in r1.text

    # 2. 9 distinct matched sites -> still below k=10 -> suppressed!
    nine_lines = "\n".join(f"{100000000 + i:09d}00015" for i in range(9))
    r2 = client.post(
        "/api/csv/diagnostic",
        headers={"X-CSRF-Token": csrf},
        data={"raw_text": nine_lines, "filename": "nine.csv"},
    )
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["matched_icpe_count"] == 9
    assert body2["risk_suppressed_below_min_batch"] is True
    assert body2["apmd_active_count"] is None

    # 3. 10 distinct matched ICPE sites (9 direct + 1 HQ SIREN + 1 invalid + 1 unknown).
    # Statuses idx 0..9: 2 OVERDUE (0,5), 2 OPEN (1,6), 2 SANCTIONED (2,7),
    # 2 LIFTED (3,8), 2 NONE (4,9) -> apmd_active=6, overdue=2, suspension=4, lifted=2.
    ten_lines = (
        ["SIRET;Libelle"]
        + [f"{100000000 + i:09d}00015;Site {i}" for i in range(9)]
        + ["10000000999999;HQ Siren 9"]  # HQ SIREN -> matches site 0009000009
        + ["BAD_SIRET;Invalid"]
        + ["88888888800099;Unknown"]
    )
    r3 = client.post(
        "/api/csv/diagnostic",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("parc.csv", ("\n".join(ten_lines)).encode("utf-8"), "text/csv")},
    )
    assert r3.status_code == 200
    body3 = r3.json()
    assert body3["filename"] == "parc.csv"
    assert body3["total_rows"] == 12
    assert body3["valid_sirets_count"] == 11
    assert body3["matched_icpe_count"] == 10
    assert body3["hq_siren_detected_count"] == 1
    assert body3["invalid_count"] == 1
    assert body3["unknown_count"] == 1
    assert body3["min_batch_threshold"] == 10
    assert body3["risk_suppressed_below_min_batch"] is False
    assert body3["apmd_active_count"] == 6
    assert body3["overdue_count"] == 2
    assert body3["suspension_risk_count"] == 4
    assert body3["lifted_count"] == 2
    assert "rows" not in body3
    assert "USINE TEST" not in r3.text
    # Strictly zero persistence to tenant watchlist!
    assert tenant_repo.count_watchlist(ws_id) == 0

    # 4. Calls #4 and #5 succeed; call #6 within 24h returns 429!
    for idx in (4, 5):
        ok = client.post(
            "/api/csv/diagnostic",
            headers={"X-CSRF-Token": csrf},
            data={"raw_text": "10000000000015\n", "filename": f"run_{idx}.csv"},
        )
        assert ok.status_code == 200

    blocked = client.post(
        "/api/csv/diagnostic",
        headers={"X-CSRF-Token": csrf},
        data={"raw_text": "10000000000015\n", "filename": "run_6.csv"},
    )
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers


def test_p1_9_free_csv_diagnostic_accepts_5000_rows_and_rejects_oversized_upload_413(
    web_stack: tuple[Any, ...],
) -> None:
    """5 000-row (> 512 KiB) CSV succeeds on /api/csv/diagnostic; > 2 MiB returns HTTP 413."""
    client, _, sender, _, _, _ = web_stack
    csrf = _login_client(client, sender, "huge-diag@corp-diag.fr")

    # 10 matched catalog sites + 4 990 additional valid SIRETs = 5 000 rows (~650 KiB).
    lines_5k = (
        ["SIRET;Libelle;Adresse;Commune;Ref"]
        + [
            (
                f"{100000000 + i:09d}00015;Site ICPE catalogue {i:04d};"
                "12 Avenue de la Logistique Zone Industrielle Nord;59000 Lille;REF-ICPE"
            )
            for i in range(10)
        ]
        + [
            (
                f"{200000000 + i:09d}00015;Etablissement tertiaire {i:04d};"
                "45 Boulevard des Entreprises Parc Tertiaire Est;69000 Lyon;REF-AGENCE"
            )
            for i in range(4_990)
        ]
    )
    payload_5k = "\n".join(lines_5k).encode("utf-8")
    assert len(payload_5k) > 512 * 1024
    assert len(payload_5k) < MAX_DIAGNOSTIC_CSV_BYTES

    ok_resp = client.post(
        "/api/csv/diagnostic",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("parc_5000.csv", payload_5k, "text/csv")},
    )
    assert ok_resp.status_code == 200
    body_5k = ok_resp.json()
    assert body_5k["total_rows"] == 5_000
    assert body_5k["matched_icpe_count"] == 10
    assert body_5k["risk_suppressed_below_min_batch"] is False
    assert body_5k["apmd_active_count"] == 6

    resp = client.post(
        "/api/csv/diagnostic",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("huge.csv", b"1" * (MAX_DIAGNOSTIC_CSV_BYTES + 1), "text/csv")},
    )
    assert resp.status_code == 413


def test_p1_7_csv_hq_siren_excludes_already_watched_sites() -> None:
    """Paid CSV preview excludes already-watched SIREN sites & marks fully-watched HQ DUPLICATE."""
    tenant = FakeTenantRepository()
    ws = Workspace(
        workspace_id="ws-paid-hq",
        name="Paid HQ",
        domain="paid-hq.fr",
        tier="portfolio",
        siret_limit=100,
        member_limit=5,
        created_at=BASE_NOW,
        updated_at=BASE_NOW,
    )
    user = User(
        user_id="usr-hq",
        email_canonical="ops@paid-hq.fr",
        email_masked="o***@paid-hq.fr",
        domain="paid-hq.fr",
        created_at=BASE_NOW,
    )
    ctx = tenant.seed_workspace(ws, user)
    catalog = FakeCatalogRepository(
        dossiers=[
            SiteDossier(
                site_id="0001000001", siret="50000000100011", siren="500000001", name="Site A"
            ),
            SiteDossier(
                site_id="0001000002", siret="50000000100029", siren="500000001", name="Site B"
            ),
            SiteDossier(
                site_id="0001000003", siret="60000000200011", siren="600000002", name="Site C"
            ),
        ]
    )
    tenant.add_watchlist_entry_atomic("ws-paid-hq", "0001000001", "usr-hq", now=BASE_NOW)
    tenant.add_watchlist_entry_atomic("ws-paid-hq", "0001000003", "usr-hq", now=BASE_NOW)
    svc = CsvImportService(tenant, catalog)

    report = svc.preview_text(
        ctx,
        text="50000000199999;HQ Partial\n60000000299999;HQ All Watched\n",
        filename="hq.csv",
    )
    assert report.rows[0].status == "HQ_MATCH"
    assert [s.site_id for s in report.rows[0].siren_candidates] == ["0001000002"]
    assert report.rows[1].status == "DUPLICATE"
    assert report.rows[1].siren_candidates == ()


# ---------------------------------------------------------------------------
# 4. P1-6, P1-7, P1-11, P1-12, P2-1, P2-4 & P1-3/P1-4 Builder
# ---------------------------------------------------------------------------


def test_p1_6_and_p2_4_french_search_labels_and_french_csv_exports(
    web_stack: tuple[Any, ...],
) -> None:
    """Portfolio search matches French labels and CSV exports emit French labels."""
    client, tenant_repo, sender, catalog_repo, _, _ = web_stack
    csrf = _login_client(client, sender, "fr-search@corp-fr.fr")
    assert (
        client.post(
            "/watchlist/add",
            data={"csrf_token": csrf, "site_id": "0009000000"},
            follow_redirects=False,
        ).status_code
        == 303
    )

    user = tenant_repo.get_user_by_email("fr-search@corp-fr.fr")
    assert user is not None
    mem = tenant_repo.get_membership_for_user(user.user_id)
    assert mem is not None
    ws = tenant_repo.get_workspace(mem.workspace_id)
    assert ws is not None
    svc = PortfolioService(tenant_repo, catalog_repo)

    # Search by French category, regime, Seveso label (case- and accent-insensitive).
    for query in ("Sécurité", "incendie", "Autorisation", "Seveso seuil haut"):
        resp = client.get("/", params={"q": query})
        assert resp.status_code == 200
        assert "USINE TEST 00" in resp.text

    # CSV exports emit French labels rather than raw enum codes.
    sites_csv = client.get("/exports/sites.csv").text
    assert '"Autorisation"' in sites_csv
    assert '"Seveso seuil haut"' in sites_csv
    assert '"Sécurité incendie et extinction"' in sites_csv
    assert '"FIRE_SAFETY_SPRINKLER"' not in sites_csv

    dl_csv = client.get("/exports/echeances.csv").text
    assert '"Sécurité incendie et extinction"' in dl_csv
    assert '"FIRE_SAFETY_SPRINKLER"' not in dl_csv
    assert svc is not None


def test_p1_7_connectors_preview_and_p1_12_deadlines_flash(
    web_stack: tuple[Any, ...],
) -> None:
    """/connecteurs JSON preview aligns with GET /v1/sites/{siret}; /echeances shows flash."""
    client, _, sender, _, _, _ = web_stack
    _login_client(client, sender, "conn-dl@corp-fr.fr")

    conn = client.get("/connecteurs")
    assert conn.status_code == 200
    assert "GET /v1/sites/{siret}" in conn.text

    dl_flash = client.get("/echeances", params={"flash": "site_added"})
    assert dl_flash.status_code == 200
    assert "Établissement ajouté à votre veille ICPE." in dl_flash.text


def test_p0_3_p1_11_p2_1_signup_pro_no_instant_email_founder_skip_and_source_attribution(
    web_stack: tuple[Any, ...],
) -> None:
    """SIGNUP_PRO persists without instant Resend email, skips founders, and records source."""
    client, tenant_repo, sender, _, _, _ = web_stack

    # 1. Founder login does NOT create SIGNUP_PRO and sends only the magic link email.
    _login_client(client, sender, "founder@vigilsite.com", source="nav_login")
    assert tenant_repo.list_canary_requests(event_type="SIGNUP_PRO") == []
    assert all(m.kind == "magic_link" for m in sender.messages)

    # 2. Regular prospect login with ?source=home_hero records source & sends ZERO canary email.
    client_pro = TestClient(client.app, base_url=DEFAULT_BASE_URL)
    conn_get = client_pro.get("/connexion", params={"source": "home_hero"})
    assert conn_get.status_code == 200
    anon_csrf = _extract_input_csrf(conn_get.text)
    conn_post = client_pro.post(
        "/connexion",
        data={
            "csrf_token": anon_csrf,
            "email": "prospect@usine-pro.fr",
            "source": "home_hero",
        },
    )
    assert conn_post.status_code == 200
    raw_token = _extract_magic_token(sender, "prospect@usine-pro.fr")
    vget = client_pro.get("/auth/verify", params={"t": raw_token})
    assert vget.status_code == 200
    vpost = client_pro.post(
        "/auth/verify",
        data={"csrf_token": _extract_input_csrf(vget.text), "token": raw_token},
        follow_redirects=False,
    )
    assert vpost.status_code == 303

    signups = tenant_repo.list_canary_requests(event_type="SIGNUP_PRO")
    assert len(signups) == 1
    assert "home_hero" in signups[0].payload_summary
    # Zero instant SIGNUP_PRO email sent via Resend (reserved for daily founder rollup!).
    assert all(m.kind == "magic_link" for m in sender.messages)

    # 3. Malicious source param is stripped and never stored or reflected.
    client_bad = TestClient(client.app, base_url=DEFAULT_BASE_URL)
    bad_get = client_bad.get("/connexion", params={"source": "<script>alert(1)</script>"})
    assert bad_get.status_code == 200
    assert "<script>alert(1)</script>" not in bad_get.text
    svc = AuthService(
        tenant_repo,
        sender,
        Settings(env="test", founder_admin_emails="founder@vigilsite.com"),
        SlidingWindowRateLimiter(enabled=False),
    )
    svc.request_magic_link(
        "clean@source-test.fr",
        client_ip="203.0.113.10",
        source="BAD SOURCE!!",
        now=BASE_NOW,
    )
    tok = _extract_magic_token(sender, "clean@source-test.fr")
    _, _ = svc.verify_magic_link_post(tok, now=BASE_NOW + timedelta(seconds=5))
    latest_signup = [
        r
        for r in tenant_repo.list_canary_requests(event_type="SIGNUP_PRO")
        if r.user_email == "clean@source-test.fr"
    ]
    assert len(latest_signup) == 1
    assert "BAD SOURCE" not in latest_signup[0].payload_summary


def test_p1_11_admin_overview_active_recent_filter_preservation_and_validation_redirect(
    web_stack: tuple[Any, ...],
) -> None:
    """Admin overview hides suspended workspaces; routes preserve filters & handle errors."""
    client, tenant_repo, sender, _, _, _ = web_stack

    # Seed a regular customer workspace and a suspended workspace.
    cust = TestClient(client.app, base_url=DEFAULT_BASE_URL)
    _login_client(cust, sender, "active-user@corp-a.fr")
    susp = TestClient(client.app, base_url=DEFAULT_BASE_URL)
    _login_client(susp, sender, "susp-user@corp-b.fr")

    susp_user = tenant_repo.get_user_by_email("susp-user@corp-b.fr")
    assert susp_user is not None
    susp_mem = tenant_repo.get_membership_for_user(susp_user.user_id)
    assert susp_mem is not None
    susp_ws_id = susp_mem.workspace_id
    tenant_repo.admin_update_workspace(
        susp_ws_id,
        tier="free",
        siret_limit=5,
        member_limit=1,
        status="suspended",
        gate_j90_qualified=False,
        internal_note="Suspended test",
        members=None,
        now=BASE_NOW + timedelta(hours=1),
    )

    founder_csrf = _login_client(client, sender, "founder@vigilsite.com")
    # AdminService.get_overview() excludes suspended workspace from recent_workspaces.
    founder_user = tenant_repo.get_user_by_email("founder@vigilsite.com")
    assert founder_user is not None
    founder_mem = tenant_repo.get_membership_for_user(founder_user.user_id)
    assert founder_mem is not None
    admin_svc = AdminService(
        tenant_repo,
        Settings(env="test", founder_admin_emails="founder@vigilsite.com"),
    )
    session_obj = next(iter(tenant_repo._sessions.values()))
    from vigilsite.domain.models import AuthenticatedContext

    founder_ws = tenant_repo.get_workspace(founder_mem.workspace_id)
    assert founder_ws is not None
    overview = admin_svc.get_overview(
        AuthenticatedContext(
            user=founder_user,
            workspace=founder_ws,
            session=session_obj,
            is_founder_admin=True,
        )
    )
    assert all(item.workspace.is_active for item in overview.recent_workspaces)
    assert susp_ws_id not in {item.workspace.workspace_id for item in overview.recent_workspaces}

    # POST /admin/demandes/{id}/statut preserves return_status & return_event_type.
    reqs = tenant_repo.list_canary_requests(event_type="SIGNUP_PRO")
    assert len(reqs) >= 1
    req_id = reqs[0].request_id
    mark_resp = client.post(
        f"/admin/demandes/{req_id}/statut",
        data={
            "csrf_token": founder_csrf,
            "status": "done",
            "return_status": "new",
            "return_event_type": "SIGNUP_PRO",
        },
        follow_redirects=False,
    )
    assert mark_resp.status_code == 303
    loc = mark_resp.headers["location"]
    assert "status=new" in loc
    assert "event_type=SIGNUP_PRO" in loc
    assert "flash=req_updated" in loc

    # POST /admin/espaces/{id} catches ValidationError (e.g. freemail member) -> flash redirect.
    bad_ws = client.post(
        f"/admin/espaces/{susp_ws_id}",
        data={
            "csrf_token": founder_csrf,
            "tier": "portfolio",
            "siret_limit": "100",
            "member_limit": "5",
            "status": "active",
            "member_emails": "not-corporate@gmail.com",
        },
        follow_redirects=False,
    )
    assert bad_ws.status_code == 303
    assert bad_ws.headers["location"] == "/admin/espaces?flash=ws_update_error"


def test_p1_3_and_p1_4_builder_french_dates_and_timeline_disambiguation(
    web_stack: tuple[Any, ...],
) -> None:
    """Deterministic summary formats dates DD/MM/YYYY; same-day timeline entries disambiguated."""
    _, _, _, catalog_repo, _, _ = web_stack

    dossier_overdue = catalog_repo.get_site_dossier("0009000000")
    assert dossier_overdue is not None
    assert dossier_overdue.ai_summary_model == "deterministic"
    assert "15/06/2026" in dossier_overdue.ai_summary
    assert "01/10/2026" in dossier_overdue.ai_summary
    assert "2026-06-15" not in dossier_overdue.ai_summary
    assert "2026-10-01" not in dossier_overdue.ai_summary

    dossier_lifted = catalog_repo.get_site_dossier("0009000003")
    assert dossier_lifted is not None
    assert "20/09/2026" in dossier_lifted.ai_summary
    assert "2026-09-20" not in dossier_lifted.ai_summary

    # Timeline: 2 identical APMD rows on 2026-06-15 deduplicated to 1;
    # 2 distinct inspection PDFs on 2026-05-10 disambiguated cleanly.
    apmd_events = [ev for ev in dossier_overdue.timeline if ev.act_type == "APMD_FORMAL_NOTICE"]
    assert len(apmd_events) == 1
    insp_events = [ev for ev in dossier_overdue.timeline if ev.act_type == "INSPECTION_REPORT"]
    assert len(insp_events) == 2
    titles = [ev.title or "" for ev in insp_events]
    assert len(set(titles)) == 2
    assert any("1/2" in t for t in titles)
    assert any("2/2" in t for t in titles)
