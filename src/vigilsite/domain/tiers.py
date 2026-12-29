"""Locked Scenario R commercial tier specifications and Canary guardrails.

All quotas, feature gates, and indicative HT pricing match the approved
VigilSite portal mockup (``design/portal_mockup.html`` v7) and founder admin
console (``design/admin_mockup.html`` v1). Zero online billing is enabled
pre-``GO_GRADUATE``.
"""

from __future__ import annotations

from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from vigilsite.exceptions import ValidationError

TierCode = Literal["free", "essentiel", "portfolio", "enterprise", "oem"]

FREE_WORKSPACES_PER_DOMAIN_CAP: Final[int] = 2
SWAP_WINDOW_DAYS: Final[int] = 30
TYPO_GRACE_SECONDS: Final[int] = 120
TYPO_GRACE_USES_PER_WINDOW: Final[int] = 1
QUOTA_ALERT_THRESHOLD_RATIO: Final[float] = 0.8
GATE_J90_TARGET_COUNT: Final[int] = 3


class TierSpec(BaseModel):
    """Immutable commercial and technical capability specification for a tier."""

    model_config = ConfigDict(frozen=True)

    code: TierCode
    label_fr: str
    short_label_fr: str
    siret_limit: int = Field(ge=1)
    member_limit: int = Field(ge=1)
    swap_limit_30d: int | None = Field(default=None, ge=0)
    daily_digest_allowed: bool
    batch_csv_allowed: bool
    teams_slack_allowed: bool
    internal_api_mcp_allowed: bool
    oem_redistribution_allowed: bool
    is_paid: bool
    is_custom_quote: bool = False
    monthly_eur_ht: int = Field(ge=0)
    annual_monthly_equiv_eur_ht: int = Field(ge=0)
    annual_total_eur_ht: int = Field(ge=0)
    annual_savings_eur_ht: int = Field(ge=0)
    default_gate_j90_qualified: bool = False
    supports_siret_addon_packs: bool = False
    addon_pack_siret_step: int | None = None
    addon_pack_monthly_eur_ht: int | None = None
    addon_pack_monthly_billing_eur_ht: int | None = None
    addon_pack_max_siret: int | None = None


TIER_ORDER: Final[tuple[TierCode, ...]] = (
    "free",
    "essentiel",
    "portfolio",
    "enterprise",
    "oem",
)

TIER_SPECS: Final[dict[TierCode, TierSpec]] = {
    "free": TierSpec(
        code="free",
        label_fr="Espace gratuit",
        short_label_fr="Gratuit",
        siret_limit=5,
        member_limit=1,
        swap_limit_30d=2,
        daily_digest_allowed=False,
        batch_csv_allowed=False,
        teams_slack_allowed=False,
        internal_api_mcp_allowed=False,
        oem_redistribution_allowed=False,
        is_paid=False,
        is_custom_quote=False,
        monthly_eur_ht=0,
        annual_monthly_equiv_eur_ht=0,
        annual_total_eur_ht=0,
        annual_savings_eur_ht=0,
        default_gate_j90_qualified=False,
    ),
    "essentiel": TierSpec(
        code="essentiel",
        label_fr="Essentiel",
        short_label_fr="Essentiel",
        siret_limit=25,
        member_limit=3,
        swap_limit_30d=10,
        daily_digest_allowed=True,
        batch_csv_allowed=True,
        teams_slack_allowed=False,
        internal_api_mcp_allowed=False,
        oem_redistribution_allowed=False,
        is_paid=True,
        is_custom_quote=False,
        monthly_eur_ht=90,
        annual_monthly_equiv_eur_ht=75,
        annual_total_eur_ht=900,
        annual_savings_eur_ht=180,
        default_gate_j90_qualified=True,
    ),
    "portfolio": TierSpec(
        code="portfolio",
        label_fr="Portefeuille",
        short_label_fr="Portefeuille",
        siret_limit=100,
        member_limit=5,
        swap_limit_30d=50,
        daily_digest_allowed=True,
        batch_csv_allowed=True,
        teams_slack_allowed=True,
        internal_api_mcp_allowed=False,
        oem_redistribution_allowed=False,
        is_paid=True,
        is_custom_quote=False,
        monthly_eur_ht=180,
        annual_monthly_equiv_eur_ht=150,
        annual_total_eur_ht=1800,
        annual_savings_eur_ht=360,
        default_gate_j90_qualified=True,
        supports_siret_addon_packs=True,
        addon_pack_siret_step=50,
        addon_pack_monthly_eur_ht=50,
        addon_pack_monthly_billing_eur_ht=60,
        addon_pack_max_siret=250,
    ),
    "enterprise": TierSpec(
        code="enterprise",
        label_fr="Entreprise",
        short_label_fr="Entreprise",
        siret_limit=500,
        member_limit=15,
        swap_limit_30d=None,
        daily_digest_allowed=True,
        batch_csv_allowed=True,
        teams_slack_allowed=True,
        internal_api_mcp_allowed=True,
        oem_redistribution_allowed=False,
        is_paid=True,
        is_custom_quote=False,
        monthly_eur_ht=390,
        annual_monthly_equiv_eur_ht=325,
        annual_total_eur_ht=3900,
        annual_savings_eur_ht=780,
        default_gate_j90_qualified=True,
    ),
    "oem": TierSpec(
        code="oem",
        label_fr="Licence OEM / API",
        short_label_fr="Licence OEM",
        siret_limit=500,
        member_limit=15,
        swap_limit_30d=None,
        daily_digest_allowed=True,
        batch_csv_allowed=True,
        teams_slack_allowed=True,
        internal_api_mcp_allowed=True,
        oem_redistribution_allowed=True,
        is_paid=True,
        is_custom_quote=True,
        monthly_eur_ht=900,
        annual_monthly_equiv_eur_ht=750,
        annual_total_eur_ht=9000,
        annual_savings_eur_ht=1800,
        default_gate_j90_qualified=True,
    ),
}


def get_tier_spec(tier: TierCode) -> TierSpec:
    """Return the locked Scenario R specification for the given tier code.

    Args:
        tier: Canonical tier identifier.

    Returns:
        Immutable ``TierSpec`` matching ``tier``.

    Raises:
        ValidationError: If ``tier`` is not a recognized Scenario R tier code.
    """
    spec = TIER_SPECS.get(tier)
    if spec is None:
        msg = f"Unknown commercial tier code: '{tier}'."
        raise ValidationError(msg)
    return spec
