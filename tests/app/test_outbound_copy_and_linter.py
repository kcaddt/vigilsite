"""Unit tests for deterministic French outbound copy generation and QA linter v7.

Covers all outbound angles (Angle A HQ, Angle B 1510, Angle B Seveso/IED/Sanction,
Angle C SSP, and Watchlist Other), ``operator_mismatch`` handling (CARTOL vs
HEULIEZ), ``matched_account`` archetype personalization, ``mailto:`` CRLF/header
injection rejection, legal company ampersands (``C&D FOODS``), and explicit
negative tests for every single one of the 9 hard linter rules.
"""

from __future__ import annotations

import urllib.parse
from datetime import UTC, date, datetime
from typing import Any

import pytest

from vigilsite.outbound.copy_generator import build_mailto_url, generate_draft_bundle
from vigilsite.outbound.linter import (
    EMAIL_T1_MAX_WORDS,
    LINKEDIN_DISAMBIGUATION_PREFIX,
    LINKEDIN_DM_T1_MAX_WORDS,
    count_words,
    lint_outbound_bundle,
)
from vigilsite.outbound.models import (
    AccountArchetype,
    OutboundAccount,
    OutboundAngle,
    OutboundDraftBundle,
    OutboundPolicyError,
    OutboundSignal,
)

_SAMPLE_PDF_URL = "https://www.georisques.gouv.fr/dossiers/installations/0007201587/apmd_2026.pdf"
_SAMPLE_LI_URL = "https://www.linkedin.com/search/results/people/?keywords=Directeur%20HSE%20France"


def _make_signal(**overrides: Any) -> OutboundSignal:
    """Create a valid frozen ``OutboundSignal`` with sensible defaults."""
    base: dict[str, Any] = {
        "site_id": "0007201587",
        "siret": "12345678900012",
        "siren": "123456789",
        "catalog_site_name": "ACME INDUSTRIE FRANCE",
        "dinum_legal_name": "ACME INDUSTRIE FRANCE SAS",
        "operator_mismatch": False,
        "municipality": "Lyon",
        "department_code": "69",
        "regime": "AUTORISATION",
        "is_seveso": False,
        "seveso_status": "NON_SEVESO",
        "is_ied": False,
        "rubriques": ("2714",),
        "enforcement_kind": "APMD",
        "act_date": date(2026, 12, 8),
        "primary_pdf_url": _SAMPLE_PDF_URL,
        "primary_category": "FIRE_SAFETY_SPRINKLER",
        "deadline_date": date(2027, 3, 10),
        "suspension_risk": True,
        "nc_count": 3,
        "siren_distinct_sites_in_history": 4,
        "score": 82,
        "reasons": ("MULTI_SITE",),
        "angle": "ANGLE_A_MULTI_SITE_HQ",
    }
    base.update(overrides)
    return OutboundSignal(**base)


def _make_account(
    archetype: AccountArchetype,
    *,
    company_name: str = "VERLINGUE COURTAGE",
) -> OutboundAccount:
    """Create a valid frozen ``OutboundAccount`` for archetype personalization tests."""
    return OutboundAccount(
        account_id=f"acct_{archetype.lower()}",
        company_name=company_name,
        domain="example-partner.fr",
        archetype=archetype,
        target_role="Directeur Technique",
        mx_gateway="GOOGLE",
        status="ACTIVE",
        created_at=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
    )


# ---------------------------------------------------------------------------
# build_mailto_url Security & Encoding Tests
# ---------------------------------------------------------------------------


def test_build_mailto_url_strictly_encodes_subject_and_body() -> None:
    """Verify RFC 3986 percent-encoding of spaces, accents, newlines, and reserved chars."""
    url = build_mailto_url(
        "contact@acme-industrie.fr",
        "Suivi ICPE (échéances & délais)",
        "Bonjour,\n\nLigne 2 avec accents : éàç ?&=+",
    )
    assert url.startswith("mailto:contact@acme-industrie.fr?subject=")
    assert "&body=" in url
    assert " " not in url
    assert "\n" not in url
    parsed = urllib.parse.urlsplit(url)
    params = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
    assert params["subject"] == ["Suivi ICPE (échéances & délais)"]
    assert params["body"] == ["Bonjour,\n\nLigne 2 avec accents : éàç ?&=+"]


def test_build_mailto_url_allows_none_or_empty_recipient() -> None:
    """Allow an unaddressed mailto draft launcher when no email is yet known."""
    url_none = build_mailto_url(None, "Objet", "Corps")
    url_empty = build_mailto_url("", "Objet", "Corps")
    assert url_none == "mailto:?subject=Objet&body=Corps"
    assert url_empty == "mailto:?subject=Objet&body=Corps"


@pytest.mark.parametrize(
    "bad_recipient",
    [
        "alice@acme.fr\r\nBcc:evil@attacker.com",
        "alice@acme.fr\nBcc:evil@attacker.com",
        "alice@acme.fr\rBcc:evil@attacker.com",
        "alice@acme.fr?bcc=evil@attacker.com",
        "alice@acme.fr&bcc=evil@attacker.com",
        "alice@acme.fr#fragment",
        "alice@acme.fr,bob@acme.fr",
        "alice@acme.fr;bob@acme.fr",
        "alice@acme.fr\x00",
        "alice @acme.fr",
        "not-an-email",
        "alice@nodot",
    ],
)
def test_build_mailto_url_rejects_header_injection_and_malformed_recipient(
    bad_recipient: str,
) -> None:
    """Reject CR/LF, query separators, multi-recipient delimiters, and invalid addresses."""
    with pytest.raises(OutboundPolicyError):
        build_mailto_url(bad_recipient, "Objet", "Corps")


@pytest.mark.parametrize("bad_subject", ["Line1\r\nBcc:evil@x.fr", "Line1\nLine2", "Sub\x00j"])
def test_build_mailto_url_rejects_crlf_in_subject(bad_subject: str) -> None:
    """Reject CR, LF, or NUL bytes in email subject."""
    with pytest.raises(OutboundPolicyError):
        build_mailto_url("alice@acme.fr", bad_subject, "Corps")


# ---------------------------------------------------------------------------
# Copy Generation Tests Across All Angles, Mismatch Guard & Archetypes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("angle", "extra_kwargs"),
    [
        ("ANGLE_A_MULTI_SITE_HQ", {"siren_distinct_sites_in_history": 5}),
        (
            "ANGLE_B_REIT_INSURANCE_1510",
            {"rubriques": ("1510",), "primary_category": "FIRE_SAFETY_SPRINKLER"},
        ),
        (
            "ANGLE_B_INSURANCE_LAW_IED",
            {
                "is_seveso": True,
                "seveso_status": "SEUIL_HAUT",
                "is_ied": True,
                "enforcement_kind": "SANCTION",
                "primary_category": "RETENTION_CONTAINMENT",
            },
        ),
        (
            "ANGLE_C_SSP_DEMAND",
            {
                "primary_category": "SOIL_GROUNDWATER",
                "be_command_required": True,
                "reasons": ("SSP_CESSATION",),
                "private_named_consultancies": ("burgeap", "ginger", "tauw"),
            },
        ),
        ("WATCHLIST_OTHER", {"primary_category": "WASTE_MANAGEMENT"}),
    ],
)
def test_generate_draft_bundle_passes_all_linter_rules_for_every_angle(
    angle: OutboundAngle,
    extra_kwargs: dict[str, Any],
) -> None:
    """Every outbound angle must synthesize clean, factual, 100% linter-passing copy."""
    signal = _make_signal(angle=angle, **extra_kwargs)
    bundle = generate_draft_bundle(
        signal,
        _SAMPLE_LI_URL,
        recipient_email="direction@acme.fr",
    )

    assert bundle.lint_passed is True
    assert bundle.lint_errors == ()
    assert count_words(bundle.email_t1_body) <= 120
    assert count_words(bundle.linkedin_dm_t1) <= 60
    assert "décembre 2026" in bundle.email_t1_body
    assert "décembre 2026" in bundle.linkedin_dm_t1
    assert "15 min" in bundle.email_t1_body
    assert LINKEDIN_DISAMBIGUATION_PREFIX in bundle.linkedin_dm_t1
    assert LINKEDIN_DISAMBIGUATION_PREFIX not in bundle.email_t1_body
    assert bundle.linkedin_search_url == _SAMPLE_LI_URL
    assert bundle.mailto_url.startswith("mailto:direction@acme.fr?subject=")
    # Never claim PDFs are scanned across any message field, and never leak recipient_email.
    for text in (
        bundle.email_subject,
        bundle.email_t1_body,
        bundle.linkedin_dm_t1,
        bundle.followup_r1_body,
        bundle.breakup_body,
    ):
        assert "scanné" not in text.lower()
        assert "direction@acme.fr" not in text.lower()
    # Relance #1 stays link-free and offers the free CSV diagnostic on reply.
    assert "diagnostic CSV gratuit" in bundle.followup_r1_body
    assert "http" not in bundle.followup_r1_body.lower()
    assert "vigilsite.com" not in bundle.followup_r1_body.lower()
    # Breakup stays concise and link-free.
    assert "http" not in bundle.breakup_body.lower()
    assert "vigilsite.com" not in bundle.breakup_body.lower()


def test_angle_a_uses_neutral_hq_consolidation_and_multi_site_count() -> None:
    """Angle A cites multi-site history and OCR deadline neutrally without accusatory tone."""
    signal = _make_signal(
        angle="ANGLE_A_MULTI_SITE_HQ",
        act_date=date(2026, 4, 15),
        deadline_date=date(2026, 10, 1),
        siren_distinct_sites_in_history=6,
        suspension_risk=True,
    )
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL)

    assert bundle.lint_passed is True
    assert "d'avril 2026" in bundle.email_t1_body
    assert "1er octobre 2026" in bundle.email_t1_body
    assert "6 sites ICPE" in bundle.email_t1_body
    assert "risque de suspension" in bundle.email_t1_body
    assert "niveau siège" in bundle.email_t1_body
    assert bundle.linkedin_dm_t1.startswith(f"Bonjour,\n\n{LINKEDIN_DISAMBIGUATION_PREFIX}")


def test_operator_mismatch_preserves_catalog_name_and_hides_closed_dinum_entity() -> None:
    """CARTOL INDUSTRIE vs HEULIEZ SAS: never misattribute closed legacy DINUM legal name."""
    signal = _make_signal(
        site_id="0007201587",
        catalog_site_name="CARTOL INDUSTRIE",
        dinum_legal_name="HEULIEZ SAS",
        parent_company_name="HOLDING ANCIENNE SAS",
        operator_mismatch=True,
        open_establishments=0,
        municipality="Cerizay",
        department_code="79",
        primary_category="PFAS_HAZARDOUS_SUBSTANCES",
        deadline_date=date(2027, 3, 10),
        nc_count=7,
        siren_distinct_sites_in_history=5,
        angle="ANGLE_A_MULTI_SITE_HQ",
    )
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL)

    assert bundle.lint_passed is True
    assert "CARTOL INDUSTRIE" in bundle.email_t1_body
    assert "CARTOL INDUSTRIE" in bundle.linkedin_dm_t1
    assert "substances dangereuses et PFAS" in bundle.email_t1_body
    assert "7 non-conformités" in bundle.email_t1_body
    assert "10 mars 2027" in bundle.email_t1_body
    # Must NOT mention closed legacy DINUM legal name, parent, or mismatched multi-site count.
    for text in (
        bundle.email_subject,
        bundle.email_t1_body,
        bundle.linkedin_dm_t1,
        bundle.followup_r1_body,
        bundle.breakup_body,
    ):
        assert "HEULIEZ" not in text
        assert "HOLDING ANCIENNE" not in text
    assert "5 sites ICPE" not in bundle.email_t1_body


@pytest.mark.parametrize(
    ("archetype", "expected_email_snippet", "expected_dm_snippet"),
    [
        ("REIT_LOGISTICS", "foncière logistique", "parcs loués"),
        ("INSURANCE_BROKER", "souscription et prévention dommages", "sites assurés"),
        ("ENV_LAW", "droit de l'environnement", "veille juridique"),
        ("EHS_ESG_SAAS", "éditeur EHS ou ESG", "plateforme"),
        ("SSP", "cabinet SSP", "missions SSP"),
        ("OTHER", "portefeuille de sites industriels", "périmètre"),
    ],
)
def test_angle_b_personalizes_to_matched_account_archetype_with_public_example_framing(
    archetype: AccountArchetype,
    expected_email_snippet: str,
    expected_dm_snippet: str,
) -> None:
    """Angle B must always frame as 'À titre d'exemple public' and tailor copy to archetype."""
    signal = _make_signal(
        angle="ANGLE_B_INSURANCE_LAW_IED",
        is_ied=True,
        rubriques=("3410",),
        primary_category="AIR_EMISSIONS_VLE",
    )
    account = _make_account(archetype)
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL, matched_account=account)

    assert bundle.lint_passed is True
    assert bundle.lint_errors == ()
    assert "À titre d'exemple public" in bundle.email_t1_body
    assert "À titre d'exemple public" in bundle.linkedin_dm_t1
    assert expected_email_snippet in bundle.email_t1_body
    assert expected_dm_snippet in bundle.linkedin_dm_t1
    for text in (
        bundle.email_subject,
        bundle.email_t1_body,
        bundle.linkedin_dm_t1,
        bundle.followup_r1_body,
        bundle.breakup_body,
    ):
        assert "scanné" not in text.lower()


def test_copy_templates_use_pdf_prefectoral_and_never_pdf_scanne() -> None:
    """Angle A, Angle C, and archetype templates use 'PDF préfectoral/préfectoraux'."""
    sig_a = _make_signal(angle="ANGLE_A_MULTI_SITE_HQ", siren_distinct_sites_in_history=3)
    bundle_a = generate_draft_bundle(sig_a, _SAMPLE_LI_URL)
    assert bundle_a.lint_passed is True
    assert "PDF préfectoral" in bundle_a.email_t1_body
    assert "PDF préfectoral" in bundle_a.linkedin_dm_t1
    assert "scanné" not in bundle_a.email_t1_body.lower()
    assert "scanné" not in bundle_a.linkedin_dm_t1.lower()

    sig_c = _make_signal(
        angle="ANGLE_C_SSP_DEMAND",
        primary_category="SOIL_GROUNDWATER",
        be_command_required=True,
    )
    bundle_c = generate_draft_bundle(sig_c, _SAMPLE_LI_URL)
    assert bundle_c.lint_passed is True
    assert "PDF préfectoral" in bundle_c.email_t1_body
    assert "PDF préfectoraux" in bundle_c.linkedin_dm_t1
    assert "scanné" not in bundle_c.email_t1_body.lower()
    assert "scanné" not in bundle_c.linkedin_dm_t1.lower()

    for arch in ("ENV_LAW", "EHS_ESG_SAAS", "OTHER"):
        sig_b = _make_signal(angle="ANGLE_B_INSURANCE_LAW_IED")
        bundle_b = generate_draft_bundle(sig_b, _SAMPLE_LI_URL, matched_account=_make_account(arch))
        assert bundle_b.lint_passed is True
        assert "PDF préfectoraux" in bundle_b.email_t1_body
        assert "scanné" not in bundle_b.email_t1_body.lower()


def test_angle_c_cites_verified_ssp_facts_and_never_leaks_private_consultancies() -> None:
    """Angle C cites PFAS/SOIL_GROUNDWATER/BE-order/cessation facts without naming private BEs."""
    signal = _make_signal(
        angle="ANGLE_C_SSP_DEMAND",
        primary_category="PFAS_HAZARDOUS_SUBSTANCES",
        be_command_required=True,
        be_command_excerpt="Bon de commande transmis à Burgeap et Ginger pour diagnostic.",
        private_named_consultancies=("burgeap", "ginger", "antea"),
        reasons=("BE_COMMAND_REQUIRED", "CESSATION_ACTIVITE"),
    )
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL)

    assert bundle.lint_passed is True
    assert "À titre d'exemple public" in bundle.email_t1_body
    assert "substances dangereuses et PFAS" in bundle.email_t1_body
    assert "prescription d'un bureau d'études" in bundle.email_t1_body
    assert "cessation d'activité" in bundle.email_t1_body
    for text in (
        bundle.email_subject,
        bundle.email_t1_body,
        bundle.linkedin_dm_t1,
        bundle.followup_r1_body,
        bundle.breakup_body,
    ):
        lowered = text.lower()
        assert "burgeap" not in lowered
        assert "ginger" not in lowered
        assert "antea" not in lowered


def test_catalog_site_name_with_legal_ampersand_passes_linter() -> None:
    """Preserve exact company names containing '&' (e.g. 'C&D FOODS') cleanly through linter."""
    signal = _make_signal(
        catalog_site_name="C&D FOODS FRANCE",
        dinum_legal_name="C&D FOODS FRANCE SAS",
        angle="ANGLE_A_MULTI_SITE_HQ",
    )
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL)

    assert bundle.lint_passed is True
    assert bundle.lint_errors == ()
    assert "C&D FOODS FRANCE" in bundle.email_t1_body
    assert "C&D FOODS FRANCE" in bundle.linkedin_dm_t1


def test_dirty_catalog_site_name_with_em_dash_and_very_long_title_still_passes_linter() -> None:
    """Dirty upstream em-dashes and oversized site names are sanitized within word budgets."""
    long_name = (
        "SOCIETE COOPERATIVE INDUSTRIELLE — LOGISTIQUE ET STOCKAGE "
        "DES PRODUITS CHIMIQUES DE LA VALLEE DU RHONE SUD EST"
    )
    signal = _make_signal(
        catalog_site_name=long_name,
        municipality="Saint-Quentin-Fallavier – Zone Nord & Sud",
        angle="ANGLE_B_REIT_INSURANCE_1510",
        rubriques=("1510",),
    )
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL)

    assert bundle.lint_passed is True
    assert bundle.lint_errors == ()
    assert count_words(bundle.email_t1_body) <= EMAIL_T1_MAX_WORDS
    assert count_words(bundle.linkedin_dm_t1) <= LINKEDIN_DM_T1_MAX_WORDS


@pytest.mark.parametrize(
    "bad_url",
    [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://www.linkedin.com/search/results/people/?keywords=HSE",
        "https://www.linkedin.com/search\r\nX-Injected: 1",
        "https://www.linkedin.com/search with spaces",
        "https://",
        "https://user:pass@www.linkedin.com/search",
    ],
)
def test_generate_draft_bundle_rejects_unsafe_linkedin_search_url(bad_url: str) -> None:
    """Fail closed if linkedin_search_url uses non-HTTPS schemes, CRLF, or credentials."""
    signal = _make_signal()
    with pytest.raises(OutboundPolicyError):
        generate_draft_bundle(signal, bad_url)


@pytest.mark.parametrize(
    "bad_diagnostic_url",
    [
        "http://vigilsite.com/fr/diagnostic-icpe/",
        "javascript:alert(1)",
        "https://vigilsite.com/fr/diagnostic-icpe/\r\nX: 1",
    ],
)
def test_generate_draft_bundle_rejects_unsafe_diagnostic_url(bad_diagnostic_url: str) -> None:
    """Fail closed if diagnostic_url uses non-HTTPS schemes or CRLF characters."""
    signal = _make_signal()
    with pytest.raises(OutboundPolicyError):
        generate_draft_bundle(signal, _SAMPLE_LI_URL, diagnostic_url=bad_diagnostic_url)


def test_generate_draft_bundle_allows_empty_linkedin_search_url() -> None:
    """Permit an empty linkedin_search_url when no search launcher is attached."""
    signal = _make_signal()
    bundle = generate_draft_bundle(signal, "")
    assert bundle.lint_passed is True
    assert bundle.linkedin_search_url == ""


# ---------------------------------------------------------------------------
# Negative Linter Tests — One Explicit Proof Per Hard Rule (Rules 1 through 9)
# ---------------------------------------------------------------------------


def _valid_bundle_and_signal() -> tuple[OutboundDraftBundle, OutboundSignal]:
    """Generate a baseline passing bundle + signal for targeted negative mutation."""
    signal = _make_signal(
        catalog_site_name="C&D FOODS",
        dinum_legal_name="C&D FOODS SAS",
        private_named_consultancies=("burgeap", "ginger"),
    )
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL)
    assert bundle.lint_passed is True
    return bundle, signal


@pytest.mark.parametrize(
    ("field_name", "bad_token"),
    [
        ("email_t1_body", "https://vigilsite.com/fr/diagnostic-icpe/"),
        ("email_t1_body", "http://example.fr"),
        ("email_t1_body", "www.vigilsite.com"),
        ("email_t1_body", "vigilsite.com"),
        ("linkedin_dm_t1", "https://vigilsite.com"),
        ("linkedin_dm_t1", "www.georisques.gouv.fr"),
        ("email_subject", "Voir vigilsite.com"),
    ],
)
def test_linter_rule1_rejects_links_in_touch1(field_name: str, bad_token: str) -> None:
    """Rule 1: reject any URL/domain link in Touch #1 fields."""
    bundle, signal = _valid_bundle_and_signal()
    mutated = bundle.model_copy(update={field_name: f"{getattr(bundle, field_name)} {bad_token}"})

    passed, errors = lint_outbound_bundle(mutated, signal)
    assert passed is False
    assert f"rule1_t1_link_forbidden:{field_name}" in errors


@pytest.mark.parametrize(
    ("field_name", "dash"),
    [
        ("email_subject", "\u2014"),
        ("email_t1_body", "\u2013"),
        ("linkedin_dm_t1", "\u2014"),
        ("followup_r1_body", "\u2013"),
        ("breakup_body", "\u2014"),
    ],
)
def test_linter_rule2_rejects_em_and_en_dashes_everywhere(field_name: str, dash: str) -> None:
    """Rule 2: reject em-dashes and en-dashes across every outbound text field."""
    bundle, signal = _valid_bundle_and_signal()
    mutated = bundle.model_copy(update={field_name: f"{getattr(bundle, field_name)} {dash} test"})

    passed, errors = lint_outbound_bundle(mutated, signal)
    assert passed is False
    assert f"rule2_em_or_en_dash_forbidden:{field_name}" in errors


@pytest.mark.parametrize(
    "field_name",
    ["email_subject", "email_t1_body", "linkedin_dm_t1", "followup_r1_body", "breakup_body"],
)
def test_linter_rule3_rejects_prose_ampersands_outside_company_name(field_name: str) -> None:
    """Rule 3: reject bare French prose '&' while still permitting 'C&D FOODS'."""
    bundle, signal = _valid_bundle_and_signal()
    mutated = bundle.model_copy(
        update={field_name: f"{getattr(bundle, field_name)} incendie & rétention"}
    )

    passed, errors = lint_outbound_bundle(mutated, signal)
    assert passed is False
    assert f"rule3_prose_ampersand_forbidden:{field_name}" in errors


def test_linter_rule4_requires_icpe_and_georisques_in_both_t1_bodies() -> None:
    """Rule 4: fail when ICPE or Géorisques anchor is missing in Email T1 or LinkedIn DM T1."""
    bundle, signal = _valid_bundle_and_signal()

    no_icpe_email = bundle.model_copy(
        update={"email_t1_body": bundle.email_t1_body.replace("ICPE", "environnement")}
    )
    passed, errors = lint_outbound_bundle(no_icpe_email, signal)
    assert passed is False
    assert "rule4_missing_icpe_anchor:email_t1_body" in errors

    no_geo_dm = bundle.model_copy(
        update={"linkedin_dm_t1": bundle.linkedin_dm_t1.replace("Géorisques", "portail public")}
    )
    passed, errors = lint_outbound_bundle(no_geo_dm, signal)
    assert passed is False
    assert "rule4_missing_georisques_anchor:linkedin_dm_t1" in errors


def test_linter_rule5_enforces_linkedin_disambiguation_channel_lock() -> None:
    """Rule 5: 'En parallèle de mon poste,' must be in LinkedIn DM and absent from Email T1."""
    bundle, signal = _valid_bundle_and_signal()

    missing_in_dm = bundle.model_copy(
        update={"linkedin_dm_t1": bundle.linkedin_dm_t1.replace(LINKEDIN_DISAMBIGUATION_PREFIX, "")}
    )
    passed, errors = lint_outbound_bundle(missing_in_dm, signal)
    assert passed is False
    assert "rule5_missing_linkedin_disambiguation:linkedin_dm_t1" in errors

    leaked_to_email = bundle.model_copy(
        update={"email_t1_body": f"En parallele de mon poste, {bundle.email_t1_body}"}
    )
    passed, errors = lint_outbound_bundle(leaked_to_email, signal)
    assert passed is False
    assert "rule5_linkedin_disambiguation_leaked:email_t1_body" in errors


@pytest.mark.parametrize(
    ("field_name", "relative_phrase"),
    [
        ("email_t1_body", "publié hier"),
        ("email_t1_body", "vu avant-hier"),
        ("email_t1_body", "prévu demain"),
        ("linkedin_dm_t1", "cette semaine"),
        ("linkedin_dm_t1", "la semaine dernière"),
    ],
)
def test_linter_rule6_rejects_relative_dates_in_t1(
    field_name: str,
    relative_phrase: str,
) -> None:
    """Rule 6a: reject fragile relative dates in Touch #1."""
    bundle, signal = _valid_bundle_and_signal()
    mutated = bundle.model_copy(
        update={field_name: f"{getattr(bundle, field_name)} {relative_phrase}"}
    )

    passed, errors = lint_outbound_bundle(mutated, signal)
    assert passed is False
    assert f"rule6_relative_date_forbidden:{field_name}" in errors


def test_linter_rule6_requires_explicit_4digit_year_not_rubrique() -> None:
    """Rule 6b: require explicit 19xx/20xx year in both T1 bodies (1510 does not count)."""
    bundle, signal = _valid_bundle_and_signal()

    no_year_email = bundle.model_copy(
        update={
            "email_t1_body": (bundle.email_t1_body.replace("2026", "1510").replace("2027", "1510"))
        }
    )
    passed, errors = lint_outbound_bundle(no_year_email, signal)
    assert passed is False
    assert "rule6_missing_explicit_year:email_t1_body" in errors

    no_year_dm = bundle.model_copy(
        update={"linkedin_dm_t1": bundle.linkedin_dm_t1.replace("2026", "1510")}
    )
    passed, errors = lint_outbound_bundle(no_year_dm, signal)
    assert passed is False
    assert "rule6_missing_explicit_year:linkedin_dm_t1" in errors


def test_linter_rule7_enforces_word_budgets() -> None:
    """Rule 7: reject LinkedIn DM > 65 words and Email T1 > 125 words."""
    bundle, signal = _valid_bundle_and_signal()

    bloated_dm = bundle.model_copy(
        update={"linkedin_dm_t1": f"{bundle.linkedin_dm_t1} {'mot ' * 40}".strip()}
    )
    passed, errors = lint_outbound_bundle(bloated_dm, signal)
    assert passed is False
    assert any(err.startswith("rule7_linkedin_dm_word_budget_exceeded:") for err in errors)

    bloated_email = bundle.model_copy(
        update={"email_t1_body": f"{bundle.email_t1_body} {'mot ' * 70}".strip()}
    )
    passed, errors = lint_outbound_bundle(bloated_email, signal)
    assert passed is False
    assert any(err.startswith("rule7_email_t1_word_budget_exceeded:") for err in errors)


@pytest.mark.parametrize(
    ("field_name", "leaked_firm"),
    [
        ("email_subject", "Burgeap"),
        ("email_t1_body", "BURGEAP"),
        ("linkedin_dm_t1", "Ginger"),
        ("followup_r1_body", "burgeap"),
        ("breakup_body", "GINGER"),
    ],
)
def test_linter_rule8_blocks_private_consultancy_leakage(
    field_name: str,
    leaked_firm: str,
) -> None:
    """Rule 8: block whole-word case-insensitive mentions of private consultancies."""
    bundle, signal = _valid_bundle_and_signal()
    mutated = bundle.model_copy(update={field_name: f"{getattr(bundle, field_name)} {leaked_firm}"})

    passed, errors = lint_outbound_bundle(mutated, signal)
    assert passed is False
    assert f"rule8_private_consultancy_leak:{field_name}" in errors


def test_linter_rule8_whole_word_does_not_false_positive_on_substring() -> None:
    """Rule 8 must not false-positive on French words like 'permets' when 'erm' is listed."""
    signal = _make_signal(private_named_consultancies=("erm",))
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL)
    assert "permets" in bundle.followup_r1_body
    assert bundle.lint_passed is True
    assert bundle.lint_errors == ()

    leaked = bundle.model_copy(update={"followup_r1_body": f"{bundle.followup_r1_body} ERM."})
    passed, errors = lint_outbound_bundle(leaked, signal)
    assert passed is False
    assert "rule8_private_consultancy_leak:followup_r1_body" in errors


@pytest.mark.parametrize("enforcement_kind", ["APMD", "SANCTION", "URGENCE", "CONSERVATOIRE"])
def test_all_enforcement_kinds_produce_singular_grammatical_linter_clean_copy(
    enforcement_kind: str,
) -> None:
    """Every enforcement kind renders clean singular French phrases passing all 9 linter rules."""
    signal = _make_signal(
        angle="ANGLE_B_INSURANCE_LAW_IED",
        enforcement_kind=enforcement_kind,
    )
    account = _make_account("INSURANCE_BROKER", company_name="MARSH & MCLENNAN")
    bundle = generate_draft_bundle(signal, _SAMPLE_LI_URL, matched_account=account)
    assert bundle.lint_passed is True
    assert bundle.lint_errors == ()


@pytest.mark.parametrize(
    ("field_name", "pii_snippet", "expected_code"),
    [
        ("email_subject", "contact@acme.fr", "rule9_pii_at_symbol_forbidden"),
        ("email_t1_body", "lucien@vigilsite.fr", "rule9_pii_at_symbol_forbidden"),
        ("linkedin_dm_t1", "06 12 34 56 78", "rule9_pii_phone_forbidden"),
        ("followup_r1_body", "+33 6 12 34 56 78", "rule9_pii_phone_forbidden"),
        ("breakup_body", "01.23.45.67.89", "rule9_pii_phone_forbidden"),
        ("email_t1_body", "0612345678", "rule9_pii_phone_forbidden"),
    ],
)
def test_linter_rule9_blocks_incidental_pii(
    field_name: str,
    pii_snippet: str,
    expected_code: str,
) -> None:
    """Rule 9: reject '@' email handles and French phone numbers in any message field."""
    bundle, signal = _valid_bundle_and_signal()
    mutated = bundle.model_copy(update={field_name: f"{getattr(bundle, field_name)} {pii_snippet}"})

    passed, errors = lint_outbound_bundle(mutated, signal)
    assert passed is False
    assert f"{expected_code}:{field_name}" in errors
