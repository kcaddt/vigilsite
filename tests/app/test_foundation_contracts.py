"""Contract tests for Stage 0 foundation modules.

Verifies:
- Fail-closed production Settings validation and dev/test ephemeral secret generation.
- Scenario R commercial tier invariants and pricing metadata.
- Frozen Pydantic v2 domain models, security validators, and UTC normalization.
- Typed exception hierarchy attributes and HTTP mappings.
- TenantRepository and CatalogRepository protocol definitions.
"""

from __future__ import annotations

import inspect
import secrets
from datetime import UTC, date, datetime, timedelta
from typing import Any, cast, get_args

import pydantic
import pytest

from vigilsite.config import Settings
from vigilsite.domain.models import (
    AuditLogEntry,
    AuthenticatedContext,
    CanaryRequest,
    CatalogMeta,
    CsvPreviewReport,
    CsvRowPreview,
    DeadlineEntry,
    MagicTokenRecord,
    MemberSpec,
    NonConformity,
    RubriqueDetail,
    SessionRecord,
    SiteDossier,
    SiteStats,
    SiteSummary,
    SwapEvent,
    TimelineEvent,
    User,
    WatchlistEntry,
    Workspace,
    WorkspaceMember,
)
from vigilsite.domain.tiers import (
    FREE_WORKSPACES_PER_DOMAIN_CAP,
    GATE_J90_TARGET_COUNT,
    SWAP_WINDOW_DAYS,
    TIER_ORDER,
    TIER_SPECS,
    TYPO_GRACE_SECONDS,
    TYPO_GRACE_USES_PER_WINDOW,
    TierCode,
    get_tier_spec,
)
from vigilsite.exceptions import (
    AuthError,
    BlockedEmailDomainError,
    CatalogUnavailableError,
    CsrfError,
    DomainWorkspaceCapError,
    ForbiddenError,
    InvalidOrExpiredTokenError,
    NotFoundError,
    QuotaExceededError,
    RateLimitExceededError,
    SwapCapExceededError,
    ValidationError,
    VigilSiteError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import CatalogRepository, TenantRepository

VALID_SHA256 = "a" * 64
VALID_SHA256_B = "b" * 64
VALID_PROD_KEY_1 = "prod-session-hmac-key-0123456789abcdef"
VALID_PROD_KEY_2 = "prod-csrf-secret-key-fedcba9876543210!"


def _valid_prod_kwargs(**overrides: Any) -> dict[str, Any]:
    """Build a valid production Settings payload with optional field overrides."""
    base: dict[str, Any] = {
        "env": "prod",
        "app_base_url": "https://app.vigilsite.com",
        "session_hmac_key": VALID_PROD_KEY_1,
        "csrf_secret": VALID_PROD_KEY_2,
        "resend_api_key": "re_live_example_key_for_unit_test",
        "resend_from_email": "VigilSite <noreply@vigilsite.com>",
        "founder_admin_emails": "Founder@VigilSite.com, ops@vigilsite.com ",
        "gcp_project_id": "marble-fund",
        "firestore_database": "(default)",
        "tenant_backend": "firestore",
        "email_backend": "resend",
        "dev_insecure_cookie": False,
        "rate_limit_enabled": True,
    }
    base.update(overrides)
    return base


class TestSettingsValidation:
    """Fail-closed configuration checks across prod, dev, and test environments."""

    def test_valid_prod_settings_accepted(self) -> None:
        """Production settings succeed when all required secrets and HTTPS checks pass."""
        settings = Settings(**_valid_prod_kwargs())
        assert settings.env == "prod"
        assert settings.is_prod is True
        assert settings.cookie_secure is True
        assert settings.normalized_app_base_url == "https://app.vigilsite.com"
        assert settings.founder_admin_email_set == frozenset(
            {"founder@vigilsite.com", "ops@vigilsite.com"}
        )
        assert settings.is_founder_admin("FOUNDER@vigilsite.com") is True
        assert settings.is_founder_admin("other@example.com") is False

    def test_secrets_redacted_from_repr(self) -> None:
        """Crypto keys and API keys never appear in repr(settings)."""
        settings = Settings(**_valid_prod_kwargs())
        rendered = repr(settings)
        assert VALID_PROD_KEY_1 not in rendered
        assert VALID_PROD_KEY_2 not in rendered
        assert "re_live_example_key_for_unit_test" not in rendered

    @pytest.mark.parametrize(
        "overrides",
        [
            {"session_hmac_key": ""},
            {"session_hmac_key": "short-key-under-32-chars"},
            {"session_hmac_key": " " * 40},
            {"csrf_secret": ""},
            {"csrf_secret": "short-csrf-under-32-chars"},
            {"csrf_secret": " " * 40},
            {"resend_api_key": ""},
            {"resend_api_key": "   "},
            {"resend_from_email": ""},
            {"founder_admin_emails": ""},
            {"founder_admin_emails": " , , "},
            {"founder_admin_emails": "not-an-email"},
            {"dev_insecure_cookie": True},
            {"app_base_url": "http://app.vigilsite.com"},
            {"app_base_url": "https://"},
            {"app_base_url": "javascript:alert(1)"},
        ],
    )
    def test_prod_fail_closed_rejects_insecure_config(self, overrides: dict[str, Any]) -> None:
        """Any missing secret, weak crypto key, HTTP URL, or insecure cookie fails in prod."""
        with pytest.raises(pydantic.ValidationError):
            Settings(**_valid_prod_kwargs(**overrides))

    def test_dev_and_test_generate_ephemeral_secrets_with_empty_admin_fail_closed(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Dev/test generate random 32+ char keys and keep empty founder allowlist fail-closed."""
        with caplog.at_level("WARNING"):
            settings = Settings(env="test", founder_admin_emails="")

        assert settings.env == "test"
        assert settings.is_prod is False
        assert len(settings.session_hmac_key) >= 32
        assert len(settings.csrf_secret) >= 32
        assert settings.session_hmac_key != settings.csrf_secret
        assert settings.founder_admin_email_set == frozenset()
        assert settings.is_founder_admin("anyone@vigilsite.com") is False
        assert settings.gcp_project_id == "marble-fund"
        assert settings.firestore_database == "(default)"
        assert settings.tenant_backend == "memory"
        assert settings.email_backend == "memory"

    def test_explicit_dev_secrets_preserved(self) -> None:
        """Explicitly supplied secrets in dev/test are preserved unchanged."""
        settings = Settings(
            env="dev",
            session_hmac_key=VALID_PROD_KEY_1,
            csrf_secret=VALID_PROD_KEY_2,
            dev_insecure_cookie=True,
        )
        assert settings.session_hmac_key == VALID_PROD_KEY_1
        assert settings.csrf_secret == VALID_PROD_KEY_2
        assert settings.cookie_secure is False

    def test_settings_instance_is_immutable(self) -> None:
        """Settings model is frozen against accidental runtime mutation."""
        settings = Settings(env="test")
        with pytest.raises(pydantic.ValidationError):
            cast(Any, settings).env = "prod"


class TestScenarioRTiers:
    """Verify locked Scenario R caps, feature gates, and pricing metadata."""

    def test_all_tier_codes_present_and_ordered(self) -> None:
        """Every TierCode literal has a matching TierSpec in canonical order."""
        literal_codes = set(get_args(TierCode))
        assert literal_codes == {"free", "essentiel", "portfolio", "enterprise", "oem"}
        assert set(TIER_SPECS.keys()) == literal_codes
        assert tuple(TIER_ORDER) == ("free", "essentiel", "portfolio", "enterprise", "oem")

    def test_free_tier_invariants(self) -> None:
        """Free tier locks 5 SIRET, 1 member, 2 swaps/30d, weekly only, no CSV/API."""
        free = get_tier_spec("free")
        assert free.siret_limit == 5
        assert free.member_limit == 1
        assert free.swap_limit_30d == 2
        assert free.daily_digest_allowed is False
        assert free.batch_csv_allowed is False
        assert free.teams_slack_allowed is False
        assert free.internal_api_mcp_allowed is False
        assert free.oem_redistribution_allowed is False
        assert free.is_paid is False
        assert free.monthly_eur_ht == 0
        assert free.annual_total_eur_ht == 0
        assert free.default_gate_j90_qualified is False

    def test_essentiel_tier_invariants(self) -> None:
        """Essentiel locks 25 SIRET, 3 members, 10 swaps, daily + batch CSV, 75/90 EUR."""
        ess = get_tier_spec("essentiel")
        assert ess.siret_limit == 25
        assert ess.member_limit == 3
        assert ess.swap_limit_30d == 10
        assert ess.daily_digest_allowed is True
        assert ess.batch_csv_allowed is True
        assert ess.teams_slack_allowed is False
        assert ess.internal_api_mcp_allowed is False
        assert ess.oem_redistribution_allowed is False
        assert ess.monthly_eur_ht == 90
        assert ess.annual_monthly_equiv_eur_ht == 75
        assert ess.annual_total_eur_ht == 900
        assert ess.annual_savings_eur_ht == 180
        assert ess.default_gate_j90_qualified is True

    def test_portfolio_tier_invariants(self) -> None:
        """Portfolio locks 100 SIRET, 5 members, 50 swaps, +50/+60 packs, 150/180 EUR."""
        port = get_tier_spec("portfolio")
        assert port.siret_limit == 100
        assert port.member_limit == 5
        assert port.swap_limit_30d == 50
        assert port.daily_digest_allowed is True
        assert port.batch_csv_allowed is True
        assert port.teams_slack_allowed is True
        assert port.internal_api_mcp_allowed is False
        assert port.oem_redistribution_allowed is False
        assert port.supports_siret_addon_packs is True
        assert port.addon_pack_siret_step == 50
        assert port.addon_pack_monthly_eur_ht == 50
        assert port.addon_pack_monthly_billing_eur_ht == 60
        assert port.addon_pack_max_siret == 250
        assert port.monthly_eur_ht == 180
        assert port.annual_monthly_equiv_eur_ht == 150
        assert port.annual_total_eur_ht == 1800
        assert port.annual_savings_eur_ht == 360
        assert port.default_gate_j90_qualified is True

    def test_enterprise_tier_invariants(self) -> None:
        """Enterprise locks 500 SIRET, 15 members, unlimited swaps, API/MCP, 325/390 EUR."""
        ent = get_tier_spec("enterprise")
        assert ent.siret_limit == 500
        assert ent.member_limit == 15
        assert ent.swap_limit_30d is None
        assert ent.daily_digest_allowed is True
        assert ent.batch_csv_allowed is True
        assert ent.teams_slack_allowed is True
        assert ent.internal_api_mcp_allowed is True
        assert ent.oem_redistribution_allowed is False
        assert ent.monthly_eur_ht == 390
        assert ent.annual_monthly_equiv_eur_ht == 325
        assert ent.annual_total_eur_ht == 3900
        assert ent.annual_savings_eur_ht == 780
        assert ent.default_gate_j90_qualified is True

    def test_oem_tier_invariants(self) -> None:
        """OEM locks custom quote starting at 9,000 EUR/yr with commercial redistribution."""
        oem = get_tier_spec("oem")
        assert oem.is_custom_quote is True
        assert oem.swap_limit_30d is None
        assert oem.internal_api_mcp_allowed is True
        assert oem.oem_redistribution_allowed is True
        assert oem.annual_total_eur_ht == 9000
        assert oem.monthly_eur_ht == 900
        assert oem.default_gate_j90_qualified is True

    def test_global_guardrail_constants_and_unknown_tier(self) -> None:
        """Global Canary guardrails match specification and unknown tiers raise ValidationError."""
        assert FREE_WORKSPACES_PER_DOMAIN_CAP == 2
        assert SWAP_WINDOW_DAYS == 30
        assert TYPO_GRACE_SECONDS == 120
        assert TYPO_GRACE_USES_PER_WINDOW == 1
        assert GATE_J90_TARGET_COUNT == 3
        with pytest.raises(ValidationError):
            get_tier_spec(cast(Any, "invalid_tier"))


class TestDomainModels:
    """Validate frozen Pydantic v2 tenant entities and catalog DTOs."""

    def test_tenant_entities_and_authenticated_context(self) -> None:
        """All Firestore entities instantiate, normalize timestamps to UTC, and are frozen."""
        now = datetime(2026, 12, 23, 8, 30, 0)  # naive normalized to UTC
        ws = Workspace(
            workspace_id="ws-01",
            name="Cabinet SSP Demo",
            domain="cabinet-ssp-demo.fr",
            tier="free",
            siret_limit=5,
            member_limit=1,
            created_at=now,
            updated_at=now,
        )
        assert ws.created_at.tzinfo == UTC
        assert ws.is_active is True
        assert ws.is_paid is False

        user = User(
            user_id="usr-01",
            email_canonical="analyse@cabinet-ssp-demo.fr",
            email_masked="a***@cabinet-ssp-demo.fr",
            domain="cabinet-ssp-demo.fr",
            created_at=now,
            last_login_at=now,
        )
        member = WorkspaceMember(
            workspace_id=ws.workspace_id,
            user_id=user.user_id,
            email_canonical=user.email_canonical,
            email_masked=user.email_masked,
            added_at=now,
        )
        entry = WatchlistEntry(
            workspace_id=ws.workspace_id,
            site_id="0003802000",
            added_by_user_id=user.user_id,
            added_at=now,
        )
        swap = SwapEvent(
            event_id="swp-01",
            workspace_id=ws.workspace_id,
            site_id="0003802000",
            is_typo_grace=False,
            created_at=now,
            expires_at=now + timedelta(days=30),
        )
        magic = MagicTokenRecord(
            token_sha256=VALID_SHA256,
            email_canonical=user.email_canonical,
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        ephemeral_csrf = secrets.token_urlsafe(16)
        session = SessionRecord(
            session_id_hash=VALID_SHA256_B,
            user_id=user.user_id,
            workspace_id=ws.workspace_id,
            csrf_secret=ephemeral_csrf,
            created_at=now,
            expires_at=now + timedelta(days=14),
        )
        assert ephemeral_csrf not in repr(session)
        assert session.is_valid_at(datetime(2026, 12, 24, 0, 0, tzinfo=UTC)) is True
        assert session.is_valid_at(datetime(2027, 2, 1, 0, 0, tzinfo=UTC)) is False

        canary = CanaryRequest(
            request_id="req-01",
            workspace_id=ws.workspace_id,
            user_masked_email=user.email_masked,
            event_type="UPGRADE_REQUEST",
            payload_summary="Upgrade to portfolio tier requested",
            suggested_tier="portfolio",
            created_at=now,
        )
        audit = AuditLogEntry(
            entry_id="aud-01",
            actor_user_id=user.user_id,
            actor_masked_email=user.email_masked,
            workspace_id=ws.workspace_id,
            action="ADMIN_UPDATE_WORKSPACE",
            summary="Tier updated",
            created_at=now,
        )
        spec = MemberSpec(
            email_canonical=user.email_canonical,
            email_masked=user.email_masked,
            domain=user.domain,
        )
        ctx = AuthenticatedContext(user=user, workspace=ws, session=session)
        assert ctx.is_founder_admin is False
        assert member.workspace_id == ws.workspace_id
        assert entry.site_id == "0003802000"
        assert swap.is_typo_grace is False
        assert magic.consumed_at is None
        assert canary.status == "new"
        assert audit.action == "ADMIN_UPDATE_WORKSPACE"
        assert spec.domain == "cabinet-ssp-demo.fr"

        with pytest.raises(pydantic.ValidationError):
            cast(Any, ws).name = "Mutated"

    def test_security_validators_reject_plaintext_hashes_and_non_georisques_urls(self) -> None:
        """Hash fields enforce 64-hex SHA-256 and PDF URLs enforce Georisques origin."""
        now = datetime.now(UTC)

        malformed_digest = "not-a-sha256-digest"
        with pytest.raises(pydantic.ValidationError):
            MagicTokenRecord(
                token_sha256=malformed_digest,
                email_canonical="a@corp.fr",
                created_at=now,
                expires_at=now + timedelta(minutes=15),
            )

        ephemeral_csrf = secrets.token_urlsafe(16)
        with pytest.raises(pydantic.ValidationError):
            SessionRecord(
                session_id_hash="short-session-id",
                user_id="usr-01",
                workspace_id="ws-01",
                csrf_secret=ephemeral_csrf,
                created_at=now,
                expires_at=now + timedelta(days=14),
            )

        with pytest.raises(pydantic.ValidationError):
            Workspace(
                workspace_id="ws-02",
                name="Free Daily Not Allowed",
                domain="corp.fr",
                tier="free",
                digest_freq="daily",
                created_at=now,
                updated_at=now,
            )

        with pytest.raises(pydantic.ValidationError):
            SiteSummary(
                site_id="0003802000",
                name="Evil PDF",
                pdf_url="https://evil.example.com/payload.pdf",
            )

        with pytest.raises(pydantic.ValidationError):
            SiteSummary(
                site_id="../etc/passwd",
                name="Traversal ID",
            )

        with pytest.raises(pydantic.ValidationError):
            SiteSummary(
                site_id="0003802000",
                siret="1234",
                name="Bad SIRET",
            )

        with pytest.raises(pydantic.ValidationError):
            DeadlineEntry(
                site_id="0003802000",
                siret="not-14-digits",
                site_name="Bad Deadline SIRET",
                status_code="OPEN",
                deadline_date=date(2027, 1, 1),
                days_remaining=10,
                is_overdue=False,
            )

        with pytest.raises(pydantic.ValidationError):
            WorkspaceMember(
                workspace_id="ws-01",
                user_id="usr-01",
                email_canonical="not-an-email",
                email_masked="n***@corp.fr",
                added_at=now,
            )

    def test_catalog_dtos_and_csv_preview_models(self) -> None:
        """All catalog DTOs and CSV preview models instantiate and validate cleanly."""
        pdf = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/abc123"
        summary = SiteSummary(
            site_id="0003802000",
            siret="89058387500020",
            siren="890583875",
            name="CL DUNKERQUE",
            city="Bourbourg",
            dept="59",
            regime="AUTORISATION",
            seveso="NON_SEVESO",
            is_ied=True,
            dreal="DREAL HdF",
            act_date=date(2026, 11, 23),
            status_code="OPEN",
            status_label="En cours (sans levée publiée)",
            deadline_date=date(2027, 5, 23),
            suspension_risk=True,
            primary_category="FIRE_SAFETY_SPRINKLER",
            pdf_url=pdf,
            pdf_pages=4,
            is_scanned=True,
        )
        dossier = SiteDossier(
            **summary.model_dump(),
            address="Port 7255",
            postal_code="59630",
            ai_summary="Synthèse IA",
            stats=SiteStats(inspections_total=15, apmd_total=10),
            rubriques=(RubriqueDetail(code="1510", regime="ENREGISTREMENT", quantity=153500.0),),
            non_conformities=(
                NonConformity(
                    category="FIRE_SAFETY_SPRINKLER",
                    summary="Défaut sprinklage",
                    source_pdf_page=3,
                ),
            ),
            timeline=(
                TimelineEvent(
                    date=date(2026, 11, 23),
                    act_type="APMD_FORMAL_NOTICE",
                    source_pdf_url=pdf,
                    themes=("Risque incendie",),
                ),
            ),
        )
        deadline = DeadlineEntry(
            site_id=summary.site_id,
            siret=summary.siret,
            site_name=summary.name,
            city=summary.city,
            dept=summary.dept,
            status_code="OPEN",
            deadline_date=date(2027, 5, 23),
            days_remaining=150,
            is_overdue=False,
            suspension_risk=True,
            pdf_url=pdf,
        )
        meta = CatalogMeta(
            synced_at=datetime(2026, 12, 23, 7, 15, tzinfo=UTC),
            synced_at_raw="2026-12-23T07:15:00Z",
            source_count=250,
            schema_version="1",
        )
        row = CsvRowPreview(
            line_number=1,
            raw_siret="89058387500020",
            normalized_siret="89058387500020",
            status="READY",
            matched_site=summary,
        )
        report = CsvPreviewReport(
            filename="sites.csv",
            total_rows=1,
            ready_count=1,
            hq_match_count=0,
            duplicate_count=0,
            invalid_count=0,
            unknown_count=0,
            remaining_quota=24,
            rows=(row,),
        )
        assert dossier.stats.apmd_total == 10
        assert len(dossier.timeline) == 1
        assert deadline.is_overdue is False
        assert meta.source_count == 250
        assert report.ready_count == 1


class TestExceptionsAndProtocols:
    """Verify exception hierarchy attributes and repository protocol scoping."""

    def test_exception_hierarchy_and_attributes(self) -> None:
        """All custom exceptions inherit from VigilSiteError with expected fields."""
        blocked = BlockedEmailDomainError("gmail.com", "freemail")
        assert isinstance(blocked, AuthError)
        assert isinstance(blocked, VigilSiteError)
        assert blocked.domain == "gmail.com"
        assert blocked.kind == "freemail"

        cap = DomainWorkspaceCapError("corp.fr")
        assert isinstance(cap, AuthError)
        assert cap.domain == "corp.fr"
        assert cap.limit == 2

        suspended = WorkspaceSuspendedError("ws-01")
        assert isinstance(suspended, AuthError)
        assert suspended.workspace_id == "ws-01"

        token_err = InvalidOrExpiredTokenError()
        assert isinstance(token_err, AuthError)

        quota = QuotaExceededError(5, current=5)
        assert isinstance(quota, VigilSiteError)
        assert quota.limit == 5
        assert quota.current == 5

        swap_err = SwapCapExceededError(2)
        assert isinstance(swap_err, VigilSiteError)
        assert swap_err.limit == 2
        assert swap_err.window_days == 30

        rate_err = RateLimitExceededError(retry_after_seconds=60)
        assert rate_err.retry_after_seconds == 60

        for exc_cls in (
            CsrfError,
            ForbiddenError,
            NotFoundError,
            ValidationError,
            CatalogUnavailableError,
        ):
            assert issubclass(exc_cls, VigilSiteError)

    def test_tenant_repository_protocol_scopes_tenant_methods_by_workspace_id(self) -> None:
        """Every tenant data method in TenantRepository explicitly takes workspace_id."""
        workspace_scoped_methods = (
            "get_workspace",
            "list_workspace_members",
            "list_watchlist",
            "get_watchlist_entry",
            "count_watchlist",
            "add_watchlist_entry_atomic",
            "add_watchlist_entries_atomic",
            "remove_watchlist_entry_atomic",
            "list_recent_swap_events",
            "update_workspace_digest",
            "revoke_workspace_sessions",
            "admin_update_workspace",
            "delete_free_workspace_atomic",
            "list_diagnostic_runs",
            "get_diagnostic_run",
            "delete_diagnostic_run",
        )
        for method_name in workspace_scoped_methods:
            method = getattr(TenantRepository, method_name)
            params = list(inspect.signature(method).parameters.keys())
            assert "workspace_id" in params, f"{method_name} must accept workspace_id"

        catalog_methods = (
            "get_meta",
            "get_site_summary",
            "get_site_dossier",
            "get_sites_by_ids",
            "get_dossiers_by_ids",
            "get_site_by_siret",
            "get_sites_by_sirets",
            "find_sites_by_siren",
            "find_sites_by_sirens",
            "search_sites",
            "list_deadlines_for_sites",
            "site_exists",
            "health_check",
        )
        for method_name in catalog_methods:
            assert hasattr(CatalogRepository, method_name), f"Missing {method_name}"
