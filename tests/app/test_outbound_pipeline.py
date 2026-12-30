"""End-to-end unit and integration tests for VigilSite's Wave 2 outbound pipeline.

Covers:
- Closed-loop ``SIGNUP_PRO`` & active workspace-domain auto-suppression
- Fail-closed Resend AUP allowlist guard (``OutboundPolicyError``) in BOTH
  ``MemoryEmailSender`` and ``ResendEmailSender`` (zero HTTP traffic on reject)
- XSS auto-escaping, strict ``mailto:`` / ``https://`` link validation, and
  ``[INTERNE — NE PAS PUBLIER]`` tagging in founder outbound briefing emails
- ``J+4`` / ``J+10`` due follow-up surfacing and non-clobbering persistence
- Curated account rotation (uncontacted -> stalest), MX gateway audit, DINUM
  cache reuse, pluggable ``OutboundDraftSink`` protocol, and ``linter_v7`` gate
- ``vigilsite.outbound.cli`` (``run --dry-run`` + ``seed-accounts`` Option 3A)
- ``vigilsite.pipeline.digest_dispatcher`` ``--founder-outbound`` integration
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.config import Settings
from vigilsite.domain.models import CanaryRequest
from vigilsite.exceptions import CatalogUnavailableError
from vigilsite.outbound import (
    MailtoLinkSink,
    OutboundDraftSink,
    OutboundRunSummary,
    OutboundService,
)
from vigilsite.outbound.cli import compute_account_id
from vigilsite.outbound.cli import main as outbound_cli_main
from vigilsite.outbound.enrichment import DinumEnricher, MxAuditResult
from vigilsite.outbound.models import (
    OutboundAccount,
    OutboundDraftBundle,
    OutboundLead,
    OutboundPolicyError,
    OutboundSignal,
    compute_lead_id,
)
from vigilsite.pipeline.digest_dispatcher import (
    main as dispatcher_cli_main,
)
from vigilsite.pipeline.digest_dispatcher import (
    run_founder_outbound_dispatch,
)
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.outbound_repo import MemoryOutboundRepository
from vigilsite.services.email_sender import (
    MemoryEmailSender,
    ResendEmailSender,
    render_founder_outbound_briefing_bodies,
)

RUN_DATE = date(2026, 12, 29)
BASE_NOW = datetime(2026, 12, 29, 7, 50, tzinfo=UTC)
GEO_PREFIX = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"


def _make_settings(**overrides: Any) -> Settings:
    """Build deterministic test Settings."""
    defaults: dict[str, Any] = {
        "env": "test",
        "app_base_url": "https://app.vigilsite.com",
        "founder_admin_emails": "lucien@vigilsite.com",
        "tenant_backend": "memory",
        "email_backend": "memory",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _make_catalog_record(
    *,
    site_id: str,
    siret: str = "31481650500023",
    name: str = "ACME LOGISTIQUE",
    city: str = "Lyon",
    dept: str = "69",
    regime: str = "AUTORISATION",
    seveso_status: str = "NON_SEVESO",
    is_ied: bool = False,
    rubriques: list[str] | None = None,
    status_code: str = "OPEN",
    act_date: str = "2026-12-18",
    deadline_date: str | None = "2027-03-10",
    suspension_risk: bool = True,
    category: str = "FIRE_SAFETY_SPRINKLER",
    nc_summary: str = "Mise en conformité sprinklage requise.",
    pdf_url: str | None = None,
    extra_pdf_url: str | None = None,
) -> dict[str, Any]:
    """Create a realistic Géorisques catalog record for ``build_catalog_from_records``."""
    resolved_pdf = pdf_url or f"{GEO_PREFIX}/apmd_{site_id}.pdf"
    timeline: list[dict[str, Any]] = [
        {
            "date": act_date,
            "act_type": (
                "SANCTION_FINE_OR_SUSPENSION"
                if status_code == "SANCTIONED"
                else "APMD_FORMAL_NOTICE"
            ),
            "title": "APMD",
            "source_pdf_url": resolved_pdf,
        }
    ]
    if extra_pdf_url:
        timeline.append(
            {
                "date": act_date,
                "act_type": "APMD_FORMAL_NOTICE",
                "title": "APMD Annexe",
                "source_pdf_url": extra_pdf_url,
            }
        )
    return {
        "site_id": site_id,
        "siret": siret,
        "siren": siret[:9],
        "establishment_name": name,
        "location": {
            "address": "10 rue de l'Industrie",
            "postal_code": "69001",
            "municipality": city,
            "department": dept,
        },
        "classification": {
            "regime": regime,
            "seveso_status": seveso_status,
            "is_ied": is_ied,
            "rubriques": rubriques or ["1510"],
        },
        "site_profile": {
            "dreal_service": "DREAL Auvergne-Rhône-Alpes",
            "activity_status": "En fonctionnement",
            "is_national_priority": False,
        },
        "enforcement_status": {
            "code": status_code,
            "label_fr": "En cours",
            "earliest_deadline_date": deadline_date,
        },
        "financial_exposure": {"suspension_risk": suspension_risk},
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": act_date,
        "source_pdf_url": resolved_pdf,
        "georisques_date_maj": "2026-12-20",
        "non_conformities": [
            {
                "category": category,
                "severity": "MAJOR",
                "summary": nc_summary,
                "compliance_deadline_date": deadline_date,
            }
        ],
        "timeline": timeline,
    }


def _make_lead(
    *,
    site_id: str = "0006100001",
    catalog_site_name: str = "ACME LOGISTIQUE",
    company_domain: str | None = "acme-logistique.fr",
    status: Any = "NEW",
    act_date: date = date(2026, 12, 18),
    next_followup_date: date | None = None,
    mailto_url: str = "mailto:?subject=Veille%20ICPE&body=Bonjour",
    linkedin_search_url: str = "https://www.linkedin.com/search/results/people/?keywords=HSE",
    private_named_consultancies: tuple[str, ...] = (),
    operator_mismatch: bool = False,
    dinum_legal_name: str | None = None,
) -> OutboundLead:
    """Build a valid frozen ``OutboundLead`` fixture."""
    signal = OutboundSignal(
        site_id=site_id,
        siret="31481650500023",
        siren="314816505",
        catalog_site_name=catalog_site_name,
        dinum_legal_name=dinum_legal_name,
        operator_mismatch=operator_mismatch,
        company_domain=company_domain,
        municipality="Lyon",
        department_code="69",
        regime="AUTORISATION",
        rubriques=("1510",),
        enforcement_kind="APMD",
        act_date=act_date,
        primary_pdf_url=f"{GEO_PREFIX}/doc_{site_id}.pdf",
        primary_category="FIRE_SAFETY_SPRINKLER",
        deadline_date=date(2027, 3, 10),
        nc_count=2,
        top_nc_summary="Défaut sprinklage cellule A.",
        private_named_consultancies=private_named_consultancies,
        score=70,
        reasons=("LOGISTICS_1510",),
        angle="ANGLE_B_REIT_INSURANCE_1510",
    )
    drafts = OutboundDraftBundle(
        email_subject="Veille ICPE 1510 sur vos parcs logistiques",
        email_t1_body=(
            "Bonjour,\n\nÀ titre d'exemple public issu de Géorisques, une mise en demeure "
            "de décembre 2026 vise le site ICPE ACME LOGISTIQUE.\n\nLucien"
        ),
        linkedin_dm_t1=(
            "Bonjour,\n\nEn parallèle de mon poste, je structure les actes ICPE sur Géorisques "
            "(décembre 2026)."
        ),
        followup_r1_body="Bonjour,\n\nRelance J+4 diagnostic CSV gratuit.\n\nLucien",
        breakup_body="Bonjour,\n\nDernier message J+10.\n\nLucien",
        mailto_url=mailto_url,
        linkedin_search_url=linkedin_search_url,
        lint_passed=True,
        lint_errors=(),
    )
    return OutboundLead(
        lead_id=compute_lead_id(site_id, act_date),
        period_key="2026-W53",
        signal=signal,
        drafts=drafts,
        mx_gateway="GOOGLE",
        recommended_channel="EMAIL_OR_LINKEDIN",
        status=status,
        created_at=BASE_NOW - timedelta(days=5),
        updated_at=BASE_NOW - timedelta(days=5),
        sent_t1_at=BASE_NOW - timedelta(days=4) if status in ("SENT_T1", "SENT_R1") else None,
        next_followup_date=next_followup_date,
    )


def _make_account(
    *,
    company_name: str,
    domain: str,
    archetype: Any,
    target_role: str = "Directeur Technique",
    status: Any = "ACTIVE",
    contact_name: str | None = None,
    contact_email: str | None = None,
    contact_linkedin_url: str | None = None,
    last_contacted_at: datetime | None = None,
    mx_gateway: Any = "UNKNOWN",
) -> OutboundAccount:
    """Build a valid frozen ``OutboundAccount`` fixture."""
    return OutboundAccount(
        account_id=compute_account_id(domain),
        company_name=company_name,
        domain=domain,
        archetype=archetype,
        target_role=target_role,
        contact_name=contact_name,
        contact_email=contact_email,
        contact_linkedin_url=contact_linkedin_url,
        mx_gateway=mx_gateway,
        status=status,
        last_contacted_at=last_contacted_at,
        created_at=BASE_NOW - timedelta(days=30),
    )


# ---------------------------------------------------------------------------
# 1. Fail-Closed Resend AUP Guard & Briefing HTML/Link Security
# ---------------------------------------------------------------------------


class TestFounderOutboundBriefingSecurity:
    """Prove fail-closed Resend AUP isolation, XSS escaping, and link validation."""

    @pytest.mark.parametrize(
        ("recipient", "allowlist"),
        [
            ("prospect@external-client.fr", ("lucien@vigilsite.com",)),
            ("lucien@vigilsite.com", ()),
            ("lucien@vigilsite.com", ("   ", "")),
            ("lucien@vigilsite.com\r\nBcc:evil@x.fr", ("lucien@vigilsite.com",)),
            ("not-an-email", ("lucien@vigilsite.com",)),
        ],
    )
    def test_memory_and_resend_senders_fail_closed_with_outbound_policy_error(
        self,
        recipient: str,
        allowlist: tuple[str, ...],
    ) -> None:
        """BOTH MemoryEmailSender and ResendEmailSender block external/empty allowlist."""
        lead = _make_lead()
        mem_sender = MemoryEmailSender()
        with pytest.raises(OutboundPolicyError):
            mem_sender.send_founder_outbound_briefing(
                recipient,
                allowed_founder_emails=allowlist,
                run_date=RUN_DATE,
                new_leads=[lead],
                due_followups=[],
                admin_outbound_url="https://app.vigilsite.com/admin/outbound",
            )
        assert mem_sender.messages == ()

        http_calls = 0

        def _handler(_request: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return httpx.Response(200, json={"id": "should_never_happen"})

        with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
            resend_sender = ResendEmailSender(
                api_key="re_test_key",
                from_email="VigilSite <noreply@auth.vigilsite.com>",
                client=client,
            )
            with pytest.raises(OutboundPolicyError):
                resend_sender.send_founder_outbound_briefing(
                    recipient,
                    allowed_founder_emails=allowlist,
                    run_date=RUN_DATE,
                    new_leads=[lead],
                    due_followups=[],
                    admin_outbound_url="https://app.vigilsite.com/admin/outbound",
                )
        assert http_calls == 0

    def test_resend_and_memory_send_to_allowlisted_founder_and_validate_links(self) -> None:
        """Allowlisted founder receives escaped HTML with safe links & internal BE warning."""
        xss_lead = _make_lead(
            catalog_site_name='ACME <script>alert("xss")</script>',
            private_named_consultancies=("burgeap", "tauw"),
            operator_mismatch=True,
            dinum_legal_name="HEULIEZ <b>SAS</b>",
            mailto_url="javascript:alert(1)",
            linkedin_search_url="http://insecure.example.com/phish",
        )
        due_lead = _make_lead(
            site_id="0006100099",
            catalog_site_name="DUE SITE SAS",
            status="SENT_T1",
            next_followup_date=RUN_DATE,
        )

        # Unsafe admin_outbound_url is rejected fail-closed.
        with pytest.raises(OutboundPolicyError):
            render_founder_outbound_briefing_bodies(
                run_date=RUN_DATE,
                new_leads=[xss_lead],
                due_followups=[due_lead],
                admin_outbound_url="javascript:alert(1)",
            )

        captured_payloads: list[dict[str, Any]] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            captured_payloads.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"id": "msg_founder_1"})

        with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
            resend_sender = ResendEmailSender(
                api_key="re_test_key",
                from_email="VigilSite <noreply@auth.vigilsite.com>",
                client=client,
            )
            resend_sender.send_founder_outbound_briefing(
                "  LUCIEN@VigilSite.com ",
                allowed_founder_emails=("lucien@vigilsite.com",),
                run_date=RUN_DATE,
                new_leads=[xss_lead],
                due_followups=[due_lead],
                admin_outbound_url="https://app.vigilsite.com/admin/outbound",
            )

        assert len(captured_payloads) == 1
        payload = captured_payloads[0]
        assert payload["to"] == ["lucien@vigilsite.com"]
        html = payload["html"]
        assert "<script>" not in html
        assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in html
        assert "HEULIEZ &lt;b&gt;SAS&lt;/b&gt;" in html
        # Unsafe hrefs on xss_lead must NOT appear as clickable links!
        assert 'href="javascript:' not in html
        assert 'href="http://insecure.example.com' not in html
        # Safe admin URL and safe due_lead links ARE rendered.
        assert 'href="https://app.vigilsite.com/admin/outbound"' in html
        assert 'href="mailto:?subject=Veille%20ICPE&amp;body=Bonjour"' in html
        assert "[INTERNE — NE PAS PUBLIER]" in html
        assert "burgeap, tauw" in html

        # Local dev http://127.0.0.1 is also accepted for admin_outbound_url.
        mem_sender = MemoryEmailSender()
        mem_sender.send_founder_outbound_briefing(
            "lucien@vigilsite.com",
            allowed_founder_emails=("lucien@vigilsite.com",),
            run_date=RUN_DATE,
            new_leads=[due_lead],
            due_followups=[],
            admin_outbound_url="http://127.0.0.1:8000/admin/outbound",
        )
        assert len(mem_sender.messages) == 1
        assert mem_sender.messages[0].kind == "founder_outbound"


# ---------------------------------------------------------------------------
# 2. OutboundDraftSink & MailtoLinkSink
# ---------------------------------------------------------------------------


class TestOutboundDraftSink:
    """Verify Option 2A MailtoLinkSink and pluggable Phase B protocol."""

    def test_mailto_link_sink_conforms_to_protocol_and_validates_uris(self) -> None:
        sink = MailtoLinkSink()
        assert isinstance(sink, OutboundDraftSink)

        lead_empty = _make_lead(mailto_url="")
        prepared = sink.prepare_draft(lead_empty)
        assert prepared.drafts.mailto_url.startswith("mailto:?subject=")

        lead_bad = _make_lead(mailto_url="javascript:alert(1)")
        with pytest.raises(OutboundPolicyError):
            sink.prepare_draft(lead_bad)

        lead_crlf = _make_lead(mailto_url="mailto:a@b.fr\r\nBcc:evil@x.fr")
        with pytest.raises(OutboundPolicyError):
            sink.prepare_draft(lead_crlf)


# ---------------------------------------------------------------------------
# 3. OutboundService Pipeline Integration (Suppression, Follow-ups, Rotation)
# ---------------------------------------------------------------------------


class TestOutboundServicePipeline:
    """Integration tests covering full weekly pipeline execution and safety invariants."""

    def test_signup_pro_auto_suppression_and_due_followups_and_non_clobber(
        self, tmp_path: Path
    ) -> None:
        """Auto-suppress active workspace domains, surface J+4 follow-ups, preserve SENT_T1."""
        db_path = tmp_path / "catalog.sqlite"
        build_catalog_from_records(
            [
                # Fresh Angle B 1510 site belonging to a company that signed up -> suppressed!
                _make_catalog_record(
                    site_id="0006100101",
                    siret="40111111100011",
                    name="SIGNED UP LOGISTIQUE",
                    rubriques=["1510"],
                ),
                # Fresh Angle B 1510 site that is eligible (with 2 same-site PDFs collapsed)
                _make_catalog_record(
                    site_id="0006100102",
                    siret="40222222200011",
                    name="FRESH WAREHOUSE SAS",
                    rubriques=["1510"],
                    extra_pdf_url=f"{GEO_PREFIX}/apmd_0006100102_extra.pdf",
                ),
                # Fresh Angle C SSP site eligible for SSP account rotation
                _make_catalog_record(
                    site_id="0006100103",
                    siret="40333333300011",
                    name="PFAS CHEMICAL SITE",
                    rubriques=["3410"],
                    category="PFAS_HAZARDOUS_SUBSTANCES",
                ),
                # Existing SENT_T1 site reappearing in catalog -> must NOT be clobbered!
                _make_catalog_record(
                    site_id="0006100104",
                    siret="40444444400011",
                    name="ALREADY SENT SITE",
                    rubriques=["1510"],
                    pdf_url=f"{GEO_PREFIX}/apmd_0006100104.pdf",
                ),
            ],
            db_path,
        )

        tenant_repo = MemoryTenantRepository()
        outbound_repo = MemoryOutboundRepository()
        email_sender = MemoryEmailSender()
        settings = _make_settings()

        # 1) Active corporate workspace (signed-up.fr) + Canary SIGNUP_PRO (canary-signed.fr)
        _, ws_active, _ = tenant_repo.get_or_create_user_and_workspace(
            email_canonical="hse@signed-up.fr",
            email_masked="h***@signed-up.fr",
            domain="signed-up.fr",
            now=BASE_NOW,
        )
        assert ws_active.is_active
        tenant_repo.create_canary_request(
            CanaryRequest(
                request_id="req_signup_pro",
                workspace_id="ws_canary_only",
                user_masked_email="q***@canary-signed.fr",
                user_email="qhse@canary-signed.fr",
                event_type="SIGNUP_PRO",
                payload_summary="Nouveau signup pro",
                created_at=BASE_NOW - timedelta(hours=2),
            )
        )
        # Suspended workspace must NOT trigger suppression.
        _, ws_susp, _ = tenant_repo.get_or_create_user_and_workspace(
            email_canonical="old@suspended-corp.fr",
            email_masked="o***@suspended-corp.fr",
            domain="suspended-corp.fr",
            now=BASE_NOW,
        )
        tenant_repo.admin_update_workspace(
            ws_susp.workspace_id,
            tier="free",
            siret_limit=5,
            member_limit=1,
            status="suspended",
            gate_j90_qualified=False,
            internal_note="",
            now=BASE_NOW,
        )

        # 2) Pre-existing open leads in outbound_repo:
        #    - One open SENT_T1 lead matching signed-up.fr (due today) -> MUST be suppressed!
        lead_to_suppress = _make_lead(
            site_id="0006100991",
            company_domain="signed-up.fr",
            status="SENT_T1",
            next_followup_date=RUN_DATE,
        )
        outbound_repo.upsert_lead(lead_to_suppress)

        #    - One open SENT_T1 lead due at J+4 (RUN_DATE) for active prospect -> MUST surface!
        lead_due_j4 = _make_lead(
            site_id="0006100104",
            catalog_site_name="ALREADY SENT SITE",
            company_domain="already-sent.fr",
            status="SENT_T1",
            act_date=date(2026, 12, 18),
            next_followup_date=RUN_DATE,
        )
        outbound_repo.upsert_lead(lead_due_j4)

        #    - One SENT_T1 lead due tomorrow -> NOT due yet.
        lead_not_due = _make_lead(
            site_id="0006100992",
            company_domain="future-followup.fr",
            status="SENT_T1",
            next_followup_date=RUN_DATE + timedelta(days=1),
        )
        outbound_repo.upsert_lead(lead_not_due)

        # 3) Curated accounts for rotation:
        #    - Uncontacted REIT (should beat contacted REIT!)
        #    - Contacted REIT (older)
        #    - Uncontacted SSP (should match Angle C PFAS site!)
        #    - Suppressed REIT matching canary-signed.fr (must be skipped!)
        acc_reit_contacted = _make_account(
            company_name="OLD REIT SA",
            domain="old-reit.fr",
            archetype="REIT_LOGISTICS",
            last_contacted_at=BASE_NOW - timedelta(days=10),
        )
        acc_reit_fresh = _make_account(
            company_name="FRESH REIT SA",
            domain="fresh-reit.fr",
            archetype="REIT_LOGISTICS",
            last_contacted_at=None,
        )
        acc_reit_suppressed = _make_account(
            company_name="CANARY SIGNED REIT",
            domain="canary-signed.fr",
            archetype="REIT_LOGISTICS",
            last_contacted_at=None,
        )
        acc_ssp = _make_account(
            company_name="HYDRO SOLS SSP",
            domain="hydro-sols.fr",
            archetype="SSP",
            target_role="Directeur Technique SSP",
            last_contacted_at=None,
        )
        for acc in (acc_reit_contacted, acc_reit_fresh, acc_reit_suppressed, acc_ssp):
            outbound_repo.upsert_account(acc)

        def _domain_resolver(siren: str | None, _name: str) -> str | None:
            if siren == "401111111":
                return "signed-up.fr"
            return None

        def _mx_auditor(domain: str | None) -> MxAuditResult:
            if domain == "fresh-reit.fr":
                return MxAuditResult(
                    domain=domain,
                    mx_gateway="MAILINBLACK",
                    recommended_channel="LINKEDIN_FIRST",
                    mx_hosts=("mx.mailinblack.com",),
                )
            return MxAuditResult(
                domain=domain,
                mx_gateway="GOOGLE",
                recommended_channel="EMAIL_OR_LINKEDIN",
                mx_hosts=("aspmx.l.google.com",),
            )

        class _RecordingDraftSink:
            def __init__(self) -> None:
                self.seen_ids: list[str] = []

            def prepare_draft(self, lead: OutboundLead) -> OutboundLead:
                self.seen_ids.append(lead.lead_id)
                return MailtoLinkSink().prepare_draft(lead)

        custom_sink = _RecordingDraftSink()
        assert isinstance(custom_sink, OutboundDraftSink)

        service = OutboundService(
            outbound_repo=outbound_repo,
            settings=settings,
            tenant_repo=tenant_repo,
            email_sender=email_sender,
            draft_sink=custom_sink,
            mx_auditor=_mx_auditor,
            domain_resolver=_domain_resolver,
            now_fn=lambda: BASE_NOW,
        )

        # First: dry-run leaves outbound_repo completely untouched and sends 0 emails.
        dry_summary = service.run_weekly_pipeline(
            db_path,
            ref_date=RUN_DATE,
            dry_run=True,
            send_founder_email=True,
            dinum_offline=True,
            mx_offline=False,
        )
        assert isinstance(dry_summary, OutboundRunSummary)
        assert dry_summary.dry_run is True
        assert dry_summary.leads_prepared == 2
        assert dry_summary.leads_persisted == 0
        assert dry_summary.leads_skipped_existing == 1
        assert dry_summary.suppressed_domains_count == 2
        assert dry_summary.suppressed_leads_count == 0
        assert dry_summary.due_followups_count == 1  # suppressed signed-up.fr filtered in preview!
        assert dry_summary.founder_emails_sent == 0
        assert email_sender.messages == ()
        # Repository still untouched after dry-run:
        still_open = outbound_repo.get_lead(lead_to_suppress.lead_id)
        assert still_open is not None and still_open.status == "SENT_T1"
        assert outbound_repo.get_emitted_urls() == frozenset()

        # Live run: suppresses signed-up.fr, rotates accounts, records URLs, sends 1 founder email.
        live_summary = service.run_weekly_pipeline(
            db_path,
            ref_date=RUN_DATE,
            dry_run=False,
            send_founder_email=True,
            dinum_offline=True,
            mx_offline=False,
        )
        assert live_summary.dry_run is False
        assert live_summary.leads_prepared == 2
        assert live_summary.leads_persisted == 2
        assert live_summary.leads_skipped_existing == 1
        assert live_summary.lint_failures == 0
        assert live_summary.suppressed_leads_count == 1
        assert live_summary.accounts_matched == 2
        assert live_summary.due_followups_count == 1
        assert live_summary.founder_emails_sent == 1

        # Verify signed-up.fr lead was suppressed and its follow-up date cleared!
        suppressed = outbound_repo.get_lead(lead_to_suppress.lead_id)
        assert suppressed is not None
        assert suppressed.status == "SUPPRESSED_SIGNUP"
        assert suppressed.next_followup_date is None

        # Verify ALREADY SENT SITE (0006100104) was NOT clobbered back to NEW!
        preserved = outbound_repo.get_lead(lead_due_j4.lead_id)
        assert preserved is not None
        assert preserved.status == "SENT_T1"
        assert preserved.next_followup_date == RUN_DATE

        # Verify FRESH WAREHOUSE got FRESH REIT SA (uncontacted) + MAILINBLACK -> LINKEDIN_FIRST
        warehouse_lead = outbound_repo.get_lead(compute_lead_id("0006100102", date(2026, 12, 18)))
        assert warehouse_lead is not None
        assert warehouse_lead.matched_account_id == acc_reit_fresh.account_id
        assert warehouse_lead.matched_account_name == "FRESH REIT SA"
        assert warehouse_lead.mx_gateway == "MAILINBLACK"
        assert warehouse_lead.recommended_channel == "LINKEDIN_FIRST"

        # Verify PFAS site got HYDRO SOLS SSP
        pfas_lead = outbound_repo.get_lead(compute_lead_id("0006100103", date(2026, 12, 18)))
        assert pfas_lead is not None
        assert pfas_lead.matched_account_id == acc_ssp.account_id

        # Verify matched accounts had last_contacted_at updated & emitted URLs include extra PDF!
        accounts_after = {acc.account_id: acc for acc in outbound_repo.list_accounts()}
        assert accounts_after[acc_reit_fresh.account_id].last_contacted_at == BASE_NOW
        assert accounts_after[acc_ssp.account_id].last_contacted_at == BASE_NOW
        assert accounts_after[acc_reit_contacted.account_id].last_contacted_at == (
            BASE_NOW - timedelta(days=10)
        )
        emitted = outbound_repo.get_emitted_urls()
        assert f"{GEO_PREFIX}/apmd_0006100102.pdf" in emitted
        assert f"{GEO_PREFIX}/apmd_0006100102_extra.pdf" in emitted

        # Verify founder briefing email sent strictly to lucien@vigilsite.com with J+4 follow-up!
        assert len(email_sender.messages) == 1
        sent = email_sender.messages[0]
        assert sent.kind == "founder_outbound"
        assert sent.to_emails == ("lucien@vigilsite.com",)
        assert "FRESH WAREHOUSE SAS" in sent.html_body
        assert "ALREADY SENT SITE" in sent.html_body
        assert "Relance J+4 diagnostic CSV gratuit" in sent.html_body
        assert "SIGNED UP LOGISTIQUE" not in sent.html_body

    def test_service_fails_closed_when_founder_allowlist_empty(self, tmp_path: Path) -> None:
        """Live send_founder_email=True with empty founder_admin_emails raises immediately."""
        db_path = tmp_path / "catalog.sqlite"
        build_catalog_from_records(
            [_make_catalog_record(site_id="0006100201", rubriques=["1510"])],
            db_path,
        )
        outbound_repo = MemoryOutboundRepository()
        email_sender = MemoryEmailSender()
        service = OutboundService(
            outbound_repo=outbound_repo,
            settings=_make_settings(founder_admin_emails=""),
            email_sender=email_sender,
            now_fn=lambda: BASE_NOW,
        )
        with pytest.raises(OutboundPolicyError):
            service.run_weekly_pipeline(
                db_path,
                ref_date=RUN_DATE,
                dry_run=False,
                send_founder_email=True,
                dinum_offline=True,
                mx_offline=True,
            )
        assert email_sender.messages == ()
        assert outbound_repo.list_leads() == []

    def test_service_excludes_lint_failed_drafts_and_counts_lint_failures(
        self, tmp_path: Path
    ) -> None:
        """Drafts failing linter_v7 are excluded from ready outreach and counted."""
        db_path = tmp_path / "catalog.sqlite"
        build_catalog_from_records(
            [_make_catalog_record(site_id="0006100301", rubriques=["1510"])],
            db_path,
        )
        outbound_repo = MemoryOutboundRepository()
        acc = _make_account(
            company_name="REIT UNTOUCHED",
            domain="reit-untouched.fr",
            archetype="REIT_LOGISTICS",
        )
        outbound_repo.upsert_account(acc)

        bad_bundle = OutboundDraftBundle(
            email_subject="Bad",
            email_t1_body="https://vigilsite.com bad",
            linkedin_dm_t1="Bad DM",
            followup_r1_body="Relance",
            breakup_body="Breakup",
            mailto_url="mailto:?subject=Bad&body=Bad",
            linkedin_search_url="https://www.linkedin.com/search/results/people/?keywords=HSE",
            lint_passed=False,
            lint_errors=("rule1_t1_link_forbidden:email_t1_body",),
        )
        service = OutboundService(
            outbound_repo=outbound_repo,
            settings=_make_settings(),
            now_fn=lambda: BASE_NOW,
        )
        with patch("vigilsite.outbound.service.generate_draft_bundle", return_value=bad_bundle):
            summary = service.run_weekly_pipeline(
                db_path,
                ref_date=RUN_DATE,
                dry_run=False,
                send_founder_email=False,
                dinum_offline=True,
                mx_offline=True,
            )

        assert summary.signals_selected == 1
        assert summary.leads_prepared == 0
        assert summary.leads_persisted == 0
        assert summary.lint_failures == 1
        assert summary.accounts_matched == 0
        assert outbound_repo.list_leads() == []
        assert outbound_repo.list_accounts()[0].last_contacted_at is None

    def test_service_uses_dinum_repo_cache_and_populates_on_live_run(self, tmp_path: Path) -> None:
        """DINUM lookups reuse outbound_repo cache and persist fresh entries when not dry_run."""
        db_path = tmp_path / "catalog.sqlite"
        build_catalog_from_records(
            [
                _make_catalog_record(
                    site_id="0006100401",
                    siret="54201442800149",
                    name="ACME FRANCE SAS",
                    rubriques=["1510"],
                )
            ],
            db_path,
        )
        dinum_calls = 0

        def _dinum_handler(_request: httpx.Request) -> httpx.Response:
            nonlocal dinum_calls
            dinum_calls += 1
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "siren": "542014428",
                            "nom_complet": "ACME FRANCE SAS",
                            "nature_juridique": "5710",
                            "categorie_entreprise": "ETI",
                            "nombre_etablissements_ouverts": 10,
                            "etat_administratif": "A",
                        }
                    ]
                },
            )

        outbound_repo = MemoryOutboundRepository()
        with httpx.Client(transport=httpx.MockTransport(_dinum_handler)) as client:
            enricher = DinumEnricher(http_client=client, min_interval_s=0.0)
            service = OutboundService(
                outbound_repo=outbound_repo,
                settings=_make_settings(),
                dinum_enricher=enricher,
                now_fn=lambda: BASE_NOW,
            )
            summary1 = service.run_weekly_pipeline(
                db_path,
                ref_date=RUN_DATE,
                dry_run=False,
                dinum_offline=False,
                mx_offline=True,
            )
            assert summary1.leads_persisted == 1
            assert dinum_calls == 1
            assert outbound_repo.get_dinum_cache("542014428", as_of_date=RUN_DATE) is not None

            # Fresh service instance with no HTTP client uses cached DINUM offline!
            service2 = OutboundService(
                outbound_repo=outbound_repo,
                settings=_make_settings(),
                now_fn=lambda: BASE_NOW,
            )
            # Clear emitted URLs to verify cache hit on second run without network.
            fresh_repo = MemoryOutboundRepository()
            cached = outbound_repo.get_dinum_cache("542014428", as_of_date=RUN_DATE)
            assert cached is not None
            fresh_repo.set_dinum_cache("542014428", cached, cached_at=RUN_DATE)
            service2 = OutboundService(
                outbound_repo=fresh_repo,
                settings=_make_settings(),
                now_fn=lambda: BASE_NOW,
            )
            summary2 = service2.run_weekly_pipeline(
                db_path,
                ref_date=RUN_DATE,
                dry_run=True,
                dinum_offline=True,
                mx_offline=True,
            )
            assert summary2.leads_prepared == 1
            assert service2.last_prepared_leads[0].signal.angle == "ANGLE_A_MULTI_SITE_HQ"
            assert dinum_calls == 1

    def test_service_wires_account_contact_fields_and_fixes_angle_linkedin_urls(
        self, tmp_path: Path
    ) -> None:
        """Verifies pre-addressed mailto, direct LinkedIn URL, Angle B/C segment & Angle A HQ."""
        db_path = tmp_path / "catalog_polish.sqlite"
        build_catalog_from_records(
            [
                # Angle A HQ site with plant suffix in catalog and acronym in DINUM
                _make_catalog_record(
                    site_id="0006200001",
                    siret="56211088200011",
                    name="LAFARGE Granulats (V.Maguelone)",
                    rubriques=["2510"],
                    is_ied=True,
                ),
                # Angle B 1510 site (highest Angle B score -> pairs with curated REIT account)
                _make_catalog_record(
                    site_id="0006200002",
                    siret="40222222200011",
                    name="VERESCENCE",
                    rubriques=["1510"],
                    status_code="SANCTIONED",
                    seveso_status="SEUIL_HAUT",
                ),
                # Second Angle B 1510 site WITHOUT remaining account -> clean 1510 segment query
                _make_catalog_record(
                    site_id="0006200005",
                    siret="40555555500011",
                    name="PROSPA",
                    rubriques=["1510"],
                    suspension_risk=True,
                ),
                # Angle C SSP site WITHOUT curated account -> must NEVER quote plant name!
                _make_catalog_record(
                    site_id="0006200003",
                    siret="40333333300011",
                    name="CARTOL INDUSTRIE",
                    rubriques=["3260"],
                    is_ied=True,
                    category="PFAS_HAZARDOUS_SUBSTANCES",
                ),
                # Angle B IED site WITHOUT remaining account -> must NEVER quote plant name!
                _make_catalog_record(
                    site_id="0006200004",
                    siret="40444444400011",
                    name="EURECAT FRANCE",
                    rubriques=["3410"],
                    is_ied=True,
                    suspension_risk=True,
                    category="AIR_EMISSIONS_VLE",
                ),
            ],
            db_path,
        )

        outbound_repo = MemoryOutboundRepository()
        outbound_repo.set_dinum_cache(
            "562110882",
            {
                "siren": "562110882",
                "nom_complet": "LAFARGE GRANULATS (LG)",
                "nature_juridique": "5710",
                "categorie_entreprise": "GE",
                "nombre_etablissements_ouverts": 120,
                "etat_administratif": "A",
            },
            cached_at=RUN_DATE,
        )
        direct_li_url = "https://www.linkedin.com/in/camille-reit-france/"
        reit_acc = _make_account(
            company_name="ARGAN LOGISTIQUE",
            domain="argan-example.fr",
            archetype="REIT_LOGISTICS",
            target_role="Directeur Technique",
            contact_name="Camille Laurent",
            contact_email="camille.laurent@argan-example.fr",
            contact_linkedin_url=direct_li_url,
        )
        outbound_repo.upsert_account(reit_acc)

        service = OutboundService(
            outbound_repo=outbound_repo,
            settings=_make_settings(),
            now_fn=lambda: BASE_NOW,
        )
        summary = service.run_weekly_pipeline(
            db_path,
            ref_date=RUN_DATE,
            dry_run=False,
            dinum_offline=True,
            mx_offline=True,
        )
        assert summary.leads_persisted == 5
        assert summary.lint_failures == 0

        by_site = {lead.signal.site_id: lead for lead in service.last_prepared_leads}

        # 1. Angle A HQ: cleaned HQ name ("LAFARGE GRANULATS"), no plant suffix or "(LG)".
        hq_lead = by_site["0006200001"]
        assert hq_lead.signal.angle == "ANGLE_A_MULTI_SITE_HQ"
        hq_kw = unquote(parse_qs(urlsplit(hq_lead.drafts.linkedin_search_url).query)["keywords"][0])
        assert '"LAFARGE GRANULATS"' in hq_kw
        assert "Maguelone" not in hq_kw
        assert "(LG)" not in hq_kw
        assert hq_lead.drafts.mailto_url.startswith("mailto:?subject=")

        # 2. Angle B 1510 WITH matched_account: pre-addressed mailto + direct LinkedIn URL,
        #    and contact_email NEVER leaks into email_t1_body or linkedin_dm_t1!
        reit_lead = by_site["0006200002"]
        assert reit_lead.matched_account_id == reit_acc.account_id
        assert reit_lead.drafts.linkedin_search_url == direct_li_url
        assert reit_lead.drafts.mailto_url.startswith(
            "mailto:camille.laurent@argan-example.fr?subject="
        )
        assert "camille.laurent@argan-example.fr" not in reit_lead.drafts.email_t1_body
        assert "camille.laurent@argan-example.fr" not in reit_lead.drafts.linkedin_dm_t1
        assert "camille.laurent@argan-example.fr" not in reit_lead.drafts.email_subject

        # 2b. Second Angle B 1510 WITHOUT matched_account: clean 1510 segment query, NEVER PROSPA.
        unpaired_1510 = by_site["0006200005"]
        assert unpaired_1510.signal.angle == "ANGLE_B_REIT_INSURANCE_1510"
        assert unpaired_1510.matched_account_id is None
        kw_1510 = unquote(
            parse_qs(urlsplit(unpaired_1510.drafts.linkedin_search_url).query)["keywords"][0]
        )
        assert "PROSPA" not in kw_1510
        assert '"logistique" France' in kw_1510

        # 3. Angle C SSP WITHOUT matched_account: segment query, NEVER CARTOL INDUSTRIE.
        ssp_lead = by_site["0006200003"]
        assert ssp_lead.signal.angle == "ANGLE_C_SSP_DEMAND"
        assert ssp_lead.matched_account_id is None
        ssp_kw = unquote(
            parse_qs(urlsplit(ssp_lead.drafts.linkedin_search_url).query)["keywords"][0]
        )
        assert "CARTOL" not in ssp_kw
        assert "Sites et Sols Pollués" in ssp_kw

        # 4. Angle B IED WITHOUT matched_account (reit_acc already used): NEVER EURECAT.
        ied_lead = by_site["0006200004"]
        assert ied_lead.signal.angle == "ANGLE_B_INSURANCE_LAW_IED"
        assert ied_lead.matched_account_id is None
        ied_kw = unquote(
            parse_qs(urlsplit(ied_lead.drafts.linkedin_search_url).query)["keywords"][0]
        )
        assert "EURECAT" not in ied_kw
        assert "Souscripteur IARD" in ied_kw

        # 5. Zero "PDF scanné" across every generated draft!
        for lead in service.last_prepared_leads:
            for field in (
                lead.drafts.email_subject,
                lead.drafts.email_t1_body,
                lead.drafts.linkedin_dm_t1,
                lead.drafts.followup_r1_body,
                lead.drafts.breakup_body,
            ):
                assert "scanné" not in field.lower()


# ---------------------------------------------------------------------------
# 4. Outbound CLI (`run` and `seed-accounts`)
# ---------------------------------------------------------------------------


class TestOutboundCli:
    """Verify ``python -m vigilsite.outbound.cli`` subcommands."""

    def test_cli_run_dry_run_writes_output_dir_and_prints_json_summary(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        db_path = tmp_path / "catalog.sqlite"
        gz_path = tmp_path / "catalog.sqlite.gz"
        build_catalog_from_records(
            [
                _make_catalog_record(
                    site_id="0006100501",
                    name="CLI TEST SITE SAS",
                    rubriques=["1510"],
                )
            ],
            db_path,
            write_gzip=True,
        )
        assert gz_path.is_file()

        out_dir = tmp_path / "cli_out"
        repo = MemoryOutboundRepository()
        rc = outbound_cli_main(
            [
                "run",
                "--input",
                str(gz_path),
                "--run-date",
                "2026-12-29",
                "--dry-run",
                "--offline",
                "--backend",
                "memory",
                "--output-dir",
                str(out_dir),
            ],
            outbound_repo=repo,
            tenant_repo=MemoryTenantRepository(),
            email_sender=MemoryEmailSender(),
            settings=_make_settings(),
        )
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["dry_run"] is True
        assert payload["leads_prepared"] == 1
        assert payload["leads_persisted"] == 0
        assert repo.list_leads() == []
        assert (out_dir / "outbound_summary_2026-12-29.json").is_file()
        leads_json = json.loads((out_dir / "outbound_leads_2026-12-29.json").read_text("utf-8"))
        assert len(leads_json["new_leads"]) == 1

    def test_cli_seed_accounts_validates_idempotently_and_rejects_pii(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        csv_path = tmp_path / "accounts.csv"
        csv_path.write_text(
            "company_name,domain,archetype,target_role\n"
            "ARGAN LOGISTIQUE,argan.fr,REIT_LOGISTICS,Directeur Technique\n"
            "TESORA SSP,tesora.fr,SSP,Directeur Technique SSP\n",
            encoding="utf-8",
        )
        repo = MemoryOutboundRepository()

        # Dry-run validates without writing.
        rc_dry = outbound_cli_main(
            [
                "seed-accounts",
                "--csv",
                str(csv_path),
                "--backend",
                "memory",
                "--offline",
                "--dry-run",
            ],
            outbound_repo=repo,
            settings=_make_settings(),
        )
        assert rc_dry == 0
        dry_out = json.loads(capsys.readouterr().out)
        assert dry_out["validated_accounts"] == 2
        assert dry_out["upserted_accounts"] == 0
        assert repo.list_accounts() == []

        # Live seed writes 2 validated accounts.
        rc_live = outbound_cli_main(
            ["seed-accounts", "--csv", str(csv_path), "--backend", "memory", "--offline"],
            outbound_repo=repo,
            settings=_make_settings(),
        )
        assert rc_live == 0
        live_out = json.loads(capsys.readouterr().out)
        assert live_out["upserted_accounts"] == 2
        seeded = repo.list_accounts()
        assert len(seeded) == 2

        # Mark one account contacted, then re-seed -> last_contacted_at MUST be preserved!
        argan_id = compute_account_id("argan.fr")
        repo.mark_account_contacted(argan_id, contacted_at=BASE_NOW)
        rc_reseed = outbound_cli_main(
            ["seed-accounts", "--csv", str(csv_path), "--backend", "memory", "--offline"],
            outbound_repo=repo,
            settings=_make_settings(),
        )
        assert rc_reseed == 0
        capsys.readouterr()
        by_id = {acc.account_id: acc for acc in repo.list_accounts()}
        assert by_id[argan_id].last_contacted_at == BASE_NOW

        # Reject CSV containing personal email PII ('@') with exit code 2 and 0 writes.
        bad_csv = tmp_path / "pii_accounts.csv"
        bad_csv.write_text(
            "company_name;domain;archetype;target_role\nACME;acme.fr;SSP;jean.dupont@acme.fr\n",
            encoding="utf-8",
        )
        fresh_repo = MemoryOutboundRepository()
        rc_bad = outbound_cli_main(
            ["seed-accounts", "--csv", str(bad_csv), "--backend", "memory", "--offline"],
            outbound_repo=fresh_repo,
            settings=_make_settings(),
        )
        assert rc_bad == 2
        assert fresh_repo.list_accounts() == []

    def test_cli_seed_accounts_optional_contact_columns_and_zero_pii_stdout(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Optional Firestore-only CSV contact columns validate cleanly and never log raw PII."""
        csv_with_contacts = tmp_path / "accounts_contacts.csv"
        csv_with_contacts.write_text(
            "company_name,domain,archetype,target_role,"
            "contact_name,contact_email,contact_linkedin_url\n"
            "ARGAN LOGISTIQUE,argan.fr,REIT_LOGISTICS,Directeur Technique,"
            "Camille Laurent,Camille.Laurent@Argan.fr,https://www.linkedin.com/in/camille-laurent/\n"
            "TESORA SSP,tesora.fr,SSP,Directeur Technique SSP,,,\n",
            encoding="utf-8",
        )
        repo = MemoryOutboundRepository()
        rc = outbound_cli_main(
            ["seed-accounts", "--csv", str(csv_with_contacts), "--backend", "memory", "--offline"],
            outbound_repo=repo,
            settings=_make_settings(),
        )
        assert rc == 0
        stdout = capsys.readouterr().out
        # Raw email and contact name must NEVER be echoed to stdout!
        assert "camille.laurent@argan.fr" not in stdout.lower()
        assert "camille laurent" not in stdout.lower()

        by_domain = {acc.domain: acc for acc in repo.list_accounts()}
        assert by_domain["argan.fr"].contact_name == "Camille Laurent"
        assert by_domain["argan.fr"].contact_email == "camille.laurent@argan.fr"
        assert (
            by_domain["argan.fr"].contact_linkedin_url
            == "https://www.linkedin.com/in/camille-laurent/"
        )
        assert by_domain["tesora.fr"].contact_name is None
        assert by_domain["tesora.fr"].contact_email is None
        assert by_domain["tesora.fr"].contact_linkedin_url is None

        # Re-seeding a 4-column CSV preserves previously stored contact fields!
        csv_4col = tmp_path / "accounts_4col.csv"
        csv_4col.write_text(
            "company_name,domain,archetype,target_role\n"
            "ARGAN LOGISTIQUE SA,argan.fr,REIT_LOGISTICS,Directeur Technique\n",
            encoding="utf-8",
        )
        rc_reseed = outbound_cli_main(
            ["seed-accounts", "--csv", str(csv_4col), "--backend", "memory", "--offline"],
            outbound_repo=repo,
            settings=_make_settings(),
        )
        assert rc_reseed == 0
        capsys.readouterr()
        reloaded = {acc.domain: acc for acc in repo.list_accounts()}["argan.fr"]
        assert reloaded.company_name == "ARGAN LOGISTIQUE SA"
        assert reloaded.contact_email == "camille.laurent@argan.fr"
        assert reloaded.contact_linkedin_url == "https://www.linkedin.com/in/camille-laurent/"

        # Reject invalid contact_email (CR/LF or malformed), '@' in contact_name, non-LinkedIn URL.
        for bad_row in (
            'ACME,acme.fr,SSP,Dir,Jean,"jean@acme.fr\r\nBcc:evil@x.fr",',
            "ACME,acme.fr,SSP,Dir,jean@acme.fr,jean@acme.fr,",
            "ACME,acme.fr,SSP,Dir,Jean,jean@acme.fr,javascript:alert(1)",
            "ACME,acme.fr,SSP,Dir,Jean,jean@acme.fr,https://evil.com/in/jean",
        ):
            bad_csv = tmp_path / "bad_contact.csv"
            bad_csv.write_text(
                "company_name,domain,archetype,target_role,"
                "contact_name,contact_email,contact_linkedin_url\n"
                f"{bad_row}\n",
                encoding="utf-8",
            )
            bad_repo = MemoryOutboundRepository()
            caplog.clear()
            rc_bad = outbound_cli_main(
                ["seed-accounts", "--csv", str(bad_csv), "--backend", "memory", "--offline"],
                outbound_repo=bad_repo,
                settings=_make_settings(),
            )
            assert rc_bad == 2
            assert bad_repo.list_accounts() == []
            assert "jean@acme.fr" not in caplog.text.lower()


# ---------------------------------------------------------------------------
# 5. Digest Dispatcher `--founder-outbound` Integration
# ---------------------------------------------------------------------------


class TestDigestDispatcherFounderOutbound:
    """Verify ``digest_dispatcher.py --founder-outbound`` reuse and idempotency."""

    def test_run_founder_outbound_dispatch_idempotent_and_fail_closed(self, tmp_path: Path) -> None:
        db_path = tmp_path / "catalog.sqlite"
        build_catalog_from_records(
            [
                _make_catalog_record(
                    site_id="0006100601",
                    name="DISPATCHER SITE SAS",
                    rubriques=["1510"],
                )
            ],
            db_path,
        )
        tenant_repo = MemoryTenantRepository()
        outbound_repo = MemoryOutboundRepository()
        email_sender = MemoryEmailSender()
        settings = _make_settings()

        # Fail-closed when founder_admin_emails is empty on live run.
        with pytest.raises(OutboundPolicyError):
            run_founder_outbound_dispatch(
                catalog_path=db_path,
                outbound_repo=outbound_repo,
                tenant_repo=tenant_repo,
                email_sender=email_sender,
                settings=_make_settings(founder_admin_emails=""),
                dry_run=False,
                dinum_offline=True,
                mx_offline=True,
                now=BASE_NOW,
                reference_date=RUN_DATE,
            )

        # First live run persists lead and sends 1 founder briefing email.
        s1 = run_founder_outbound_dispatch(
            catalog_path=db_path,
            outbound_repo=outbound_repo,
            tenant_repo=tenant_repo,
            email_sender=email_sender,
            settings=settings,
            dry_run=False,
            dinum_offline=True,
            mx_offline=True,
            now=BASE_NOW,
            reference_date=RUN_DATE,
        )
        assert s1.leads_persisted == 1
        assert s1.founder_emails_sent == 1
        assert len(email_sender.messages) == 1

        # Second run same ISO week sends 0 duplicate founder emails!
        s2 = run_founder_outbound_dispatch(
            catalog_path=db_path,
            outbound_repo=outbound_repo,
            tenant_repo=tenant_repo,
            email_sender=email_sender,
            settings=settings,
            dry_run=False,
            dinum_offline=True,
            mx_offline=True,
            now=BASE_NOW + timedelta(hours=1),
            reference_date=RUN_DATE,
        )
        assert s2.founder_emails_sent == 0
        assert len(email_sender.messages) == 1

    def test_run_founder_outbound_dispatch_marks_delivery_failed_on_post_claim_error(
        self, tmp_path: Path
    ) -> None:
        """Any post-claim failure (e.g. CatalogUnavailableError) marks delivery 'failed'."""
        missing_catalog = tmp_path / "does_not_exist.sqlite"
        tenant_repo = MemoryTenantRepository()
        outbound_repo = MemoryOutboundRepository()
        email_sender = MemoryEmailSender()
        settings = _make_settings()

        with pytest.raises(CatalogUnavailableError):
            run_founder_outbound_dispatch(
                catalog_path=missing_catalog,
                outbound_repo=outbound_repo,
                tenant_repo=tenant_repo,
                email_sender=email_sender,
                settings=settings,
                dry_run=False,
                dinum_offline=True,
                mx_offline=True,
                now=BASE_NOW,
                reference_date=RUN_DATE,
            )

        delivery = tenant_repo.get_digest_delivery("founder:outbound:2026-W53")
        assert delivery is not None
        assert delivery.status == "failed"
        assert delivery.sent_count == 0
        assert email_sender.messages == ()

    def test_dispatcher_cli_founder_outbound_standalone_and_combined_reuses_single_download(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_path = tmp_path / "catalog.sqlite"
        build_catalog_from_records(
            [_make_catalog_record(site_id="0006100701", rubriques=["1510"])],
            db_path,
        )
        monkeypatch.setenv("ENV", "test")
        monkeypatch.setenv("TENANT_BACKEND", "memory")
        monkeypatch.setenv("EMAIL_BACKEND", "memory")
        monkeypatch.setenv("CATALOG_SQLITE_PATH", str(db_path))
        monkeypatch.setenv("FOUNDER_ADMIN_EMAILS", "lucien@vigilsite.com")

        # Standalone --founder-outbound --dry-run (no --cadence needed).
        assert dispatcher_cli_main(["--founder-outbound", "--dry-run", "--outbound-offline"]) == 0

        # Combined --cadence weekly --founder-outbound --dry-run.
        assert (
            dispatcher_cli_main(
                ["--cadence", "weekly", "--founder-outbound", "--dry-run", "--outbound-offline"]
            )
            == 0
        )

        # Neither --cadence nor --founder-outbound -> exit code 2.
        assert dispatcher_cli_main(["--dry-run"]) == 2

        # When catalog is downloaded from GCS, combined run downloads it strictly ONCE!
        monkeypatch.setenv("CATALOG_SQLITE_PATH", str(tmp_path / "missing_local.sqlite"))
        download_calls = 0

        def _fake_download(
            _bucket: str,
            _obj: str,
            dest: Path,
            **_kwargs: Any,
        ) -> tuple[Path, str]:
            nonlocal download_calls
            download_calls += 1
            dest.write_bytes(db_path.read_bytes())
            return dest, "gen-1"

        with patch(
            "vigilsite.pipeline.digest_dispatcher.download_catalog_from_gcs_with_generation",
            side_effect=_fake_download,
        ):
            rc = dispatcher_cli_main(
                ["--cadence", "weekly", "--founder-outbound", "--dry-run", "--outbound-offline"]
            )
        assert rc == 0
        assert download_calls == 1


@pytest.mark.parametrize(
    "entrypoint_module",
    [
        "vigilsite.repositories.outbound_repo",
        "vigilsite.web.app",
        "vigilsite.pipeline.digest_dispatcher",
        "vigilsite.services.email_sender",
        "vigilsite.outbound.cli",
        "vigilsite.web.routes_outbound_admin",
    ],
)
def test_production_entrypoints_import_cleanly_from_cold_module_state(
    entrypoint_module: str,
) -> None:
    """Every production entrypoint must import without circular ImportError from cold state."""
    import importlib
    import sys

    saved_modules = {
        name: mod
        for name, mod in sys.modules.items()
        if name == "vigilsite" or name.startswith("vigilsite.")
    }
    try:
        for name in list(saved_modules):
            sys.modules.pop(name, None)
        imported = importlib.import_module(entrypoint_module)
        assert imported is not None
    finally:
        for name in [
            k for k in list(sys.modules) if k == "vigilsite" or k.startswith("vigilsite.")
        ]:
            sys.modules.pop(name, None)
        sys.modules.update(saved_modules)
