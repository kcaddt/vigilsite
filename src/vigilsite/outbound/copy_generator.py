"""Deterministic French outbound copy synthesizer and safe ``mailto:`` builder.

Generates zero-hallucination, plain-text French outreach drafts grounded strictly
in pre-extracted ``OutboundSignal`` catalog facts (Géorisques metadata and
``gemini-helium`` OCR outputs). Every generated bundle is automatically checked
against ``lint_outbound_bundle`` before being returned.
"""

from __future__ import annotations

import re
import urllib.parse
from datetime import date
from typing import Final

from vigilsite.outbound.linter import (
    LINKEDIN_DISAMBIGUATION_PREFIX,
    count_words,
    lint_outbound_bundle,
)
from vigilsite.outbound.models import (
    AccountArchetype,
    OutboundAccount,
    OutboundDraftBundle,
    OutboundPolicyError,
    OutboundSignal,
)

DEFAULT_DIAGNOSTIC_URL: Final[str] = "https://vigilsite.com/fr/diagnostic-icpe/"
_EMAIL_T1_TARGET_WORDS: Final[int] = 120
_LINKEDIN_DM_TARGET_WORDS: Final[int] = 60

_FRENCH_MONTHS: Final[tuple[str, ...]] = (
    "",
    "janvier",
    "février",
    "mars",
    "avril",
    "mai",
    "juin",
    "juillet",
    "août",
    "septembre",
    "octobre",
    "novembre",
    "décembre",
)
_VOWEL_MONTH_NUMBERS: Final[frozenset[int]] = frozenset({4, 8, 10})

_CATEGORY_LABELS_FR: Final[dict[str, str]] = {
    "FIRE_SAFETY_SPRINKLER": "sécurité incendie et moyens d'extinction",
    "RETENTION_CONTAINMENT": "rétention et confinement des eaux",
    "WATER_DISCHARGE_VLE": "rejets aqueux et surveillance des eaux",
    "AIR_EMISSIONS_VLE": "émissions atmosphériques",
    "WASTE_MANAGEMENT": "gestion des déchets",
    "UNLABELED_OR_ILLEGAL_STORAGE": "tenue de l'état des stocks et entreposage",
    "ADMINISTRATIVE_DECLARATION": "obligations déclaratives et suivi réglementaire",
    "NOISE_NUISANCE": "bruit et nuisances sonores",
    "NOISE_VIBRATION": "bruit et vibrations",
    "PFAS_HAZARDOUS_SUBSTANCES": "substances dangereuses et PFAS",
    "ATEX_ELECTRICAL": "installations électriques et zonage ATEX",
    "SOIL_GROUNDWATER": "sols et eaux souterraines",
    "OTHER": "prescriptions techniques ICPE",
}

_CATEGORY_SHORT_DM_FR: Final[dict[str, str]] = {
    "FIRE_SAFETY_SPRINKLER": "sécurité incendie",
    "RETENTION_CONTAINMENT": "rétention des eaux",
    "WATER_DISCHARGE_VLE": "rejets aqueux",
    "AIR_EMISSIONS_VLE": "émissions atmosphériques",
    "WASTE_MANAGEMENT": "gestion des déchets",
    "UNLABELED_OR_ILLEGAL_STORAGE": "état des stocks",
    "ADMINISTRATIVE_DECLARATION": "obligations déclaratives",
    "NOISE_NUISANCE": "nuisances sonores",
    "NOISE_VIBRATION": "bruit et vibrations",
    "PFAS_HAZARDOUS_SUBSTANCES": "substances PFAS",
    "ATEX_ELECTRICAL": "installations ATEX",
    "SOIL_GROUNDWATER": "sols et eaux souterraines",
    "OTHER": "prescriptions ICPE",
}

_ENFORCEMENT_EMAIL_LABELS_FR: Final[dict[str, str]] = {
    "APMD": "une mise en demeure (APMD)",
    "SANCTION": "un arrêté de sanction administrative",
    "URGENCE": "un arrêté de mesures d'urgence",
    "CONSERVATOIRE": "un arrêté de mesures conservatoires",
}

_ENFORCEMENT_DM_LABELS_FR: Final[dict[str, str]] = {
    "APMD": "une APMD",
    "SANCTION": "une sanction ICPE",
    "URGENCE": "un arrêté d'urgence",
    "CONSERVATOIRE": "un arrêté conservatoire",
}

_ARCHETYPE_COPY: Final[dict[AccountArchetype, dict[str, str]]] = {
    "REIT_LOGISTICS": {
        "subject": "Veille ICPE 1510 sur vos parcs logistiques",
        "pain": (
            "Pour une foncière logistique, ces prescriptions exploitant "
            "(incendie, rétention ou risque de suspension) restent souvent "
            "difficiles à détecter entre deux audits."
        ),
        "question": "Comment suivez-vous ces arrêtés sur vos actifs loués ?",
        "dm_question": "Comment suivez-vous ces arrêtés sur vos parcs loués ?",
    },
    "INSURANCE_BROKER": {
        "subject": "Veille ICPE en cours de police sur vos risques industriels",
        "pain": (
            "En souscription et prévention dommages, détecter une mise en demeure "
            "ou un risque de suspension en cours de contrat évite des angles morts majeurs."
        ),
        "question": "Comment vos équipes détectent-elles ces arrêtés sur les sites assurés ?",
        "dm_question": "Comment détectez-vous ces arrêtés sur vos sites assurés ?",
    },
    "ENV_LAW": {
        "subject": "Suivi structuré des arrêtés ICPE et sanctions DREAL",
        "pain": (
            "Pour un cabinet en droit de l'environnement, suivre ces mises en demeure "
            "et sanctions publiées en PDF préfectoraux demande une veille lourde."
        ),
        "question": "Comment votre équipe suit-elle ces arrêtés par rubrique ou secteur ?",
        "dm_question": "Comment suivez-vous ces arrêtés ICPE pour votre veille juridique ?",
    },
    "EHS_ESG_SAAS": {
        "subject": "Données ICPE structurées issues de Géorisques pour votre produit",
        "pain": (
            "Pour un éditeur EHS ou ESG, maintenir l'extraction sur des PDF préfectoraux "
            "et le suivi par SIRET reste coûteux à industrialiser."
        ),
        "question": "Comment couvrez-vous ces signaux réglementaires ICPE dans votre outil ?",
        "dm_question": "Comment intégrez-vous ces signaux ICPE dans votre plateforme ?",
    },
    "SSP": {
        "subject": "Signaux ICPE et prescriptions sols sur Géorisques",
        "pain": (
            "Pour un cabinet SSP, repérer tôt les arrêtés préfectoraux liés aux sols, "
            "eaux souterraines ou cessations évite une veille manuelle fastidieuse."
        ),
        "question": "Comment votre équipe repère-t-elle ces prescriptions DREAL ?",
        "dm_question": "Comment repérez-vous ces prescriptions DREAL pour vos missions SSP ?",
    },
    "OTHER": {
        "subject": "Veille structurée des arrêtés ICPE sur Géorisques",
        "pain": (
            "Suivre ces arrêtés ICPE publiés en PDF préfectoraux sur un portefeuille "
            "de sites industriels reste souvent manuel."
        ),
        "question": "Comment vos équipes suivent-elles ces publications DREAL ?",
        "dm_question": "Comment suivez-vous ces arrêtés DREAL sur votre périmètre ?",
    },
}

_FORBIDDEN_MAILTO_RECIPIENT_CHARS: Final[tuple[str, ...]] = (
    "\r",
    "\n",
    "?",
    "&",
    "#",
    ",",
    ";",
    "\x00",
)
_WHITESPACE_RE: Final[re.Pattern[str]] = re.compile(r"\s+")
_FRENCH_PHONE_SCRUB_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:(?:\+|00)33[\s.-]*(?:\(0\)[\s.-]*)?[1-9](?:[\s.-]?\d{2}){4}"
    r"|0[1-9](?:[\s.-]?\d{2}){4})(?!\d)"
)


def _format_month_year_fr(value: date) -> str:
    """Format a calendar date as an explicit French month + 4-digit year."""
    return f"{_FRENCH_MONTHS[value.month]} {value.year}"


def _format_de_month_year_fr(value: date) -> str:
    """Format a French ``de``/``d'`` + month + 4-digit year prepositional phrase."""
    prefix = "d'" if value.month in _VOWEL_MONTH_NUMBERS else "de "
    return f"{prefix}{_format_month_year_fr(value)}"


def _format_full_date_fr(value: date) -> str:
    """Format a calendar date as explicit French day + month + 4-digit year."""
    day_token = "1er" if value.day == 1 else str(value.day)
    return f"{day_token} {_FRENCH_MONTHS[value.month]} {value.year}"


def _sanitize_site_name(raw_name: str) -> str:
    """Sanitize a catalog site name while preserving legal ampersands verbatim."""
    collapsed = _WHITESPACE_RE.sub(" ", raw_name).strip()
    no_dashes = collapsed.replace("\u2014", "-").replace("\u2013", "-")
    no_at = no_dashes.replace("@", " ")
    no_phone = _FRENCH_PHONE_SCRUB_RE.sub("", no_at)
    return _WHITESPACE_RE.sub(" ", no_phone).strip()


def _sanitize_prose_fragment(raw_text: str) -> str:
    """Sanitize a non-company prose fragment (municipality, department) for French copy."""
    sanitized = _sanitize_site_name(raw_text)
    sanitized = sanitized.replace("&", " et ")
    return _WHITESPACE_RE.sub(" ", sanitized).strip()


def _validate_optional_https_url(url: str, *, field_name: str) -> str:
    """Validate an optional HTTPS URL against CRLF, control-char, and scheme injection."""
    if not url:
        return ""
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        msg = f"{field_name} must not contain whitespace or control characters."
        raise OutboundPolicyError(msg)
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        msg = f"{field_name} must be a valid HTTPS URL without embedded credentials."
        raise OutboundPolicyError(msg)
    return url


def build_mailto_url(recipient_email: str | None, subject: str, body: str) -> str:
    """Build a header-injection-safe ``mailto:`` URL with RFC 3986 encoding.

    Strictly rejects CR/LF, query separators (``?``, ``&``), fragment markers,
    multi-recipient delimiters, and malformed email addresses to prevent
    ``mailto:`` header injection.

    Args:
        recipient_email: Optional target recipient email address (may be ``None``
            or empty for an unaddressed draft launcher).
        subject: Single-line email subject (must not contain CR/LF).
        body: Plain-text email body.

    Returns:
        Properly percent-encoded ``mailto:`` URI string.

    Raises:
        OutboundPolicyError: If ``recipient_email``, ``subject``, or ``body``
            contains forbidden header/CRLF injection characters.
    """
    if any(ch in subject for ch in ("\r", "\n", "\x00")):
        msg = "Email subject must not contain CR, LF, or NUL characters."
        raise OutboundPolicyError(msg)
    if "\x00" in body:
        msg = "Email body must not contain NUL characters."
        raise OutboundPolicyError(msg)

    recipient_part = ""
    if recipient_email is not None:
        if any(ch in recipient_email for ch in _FORBIDDEN_MAILTO_RECIPIENT_CHARS):
            msg = "recipient_email contains forbidden mailto header/URI injection characters."
            raise OutboundPolicyError(msg)
        cleaned = recipient_email.strip()
        if cleaned:
            if any(ch.isspace() for ch in cleaned):
                msg = "recipient_email must not contain internal whitespace."
                raise OutboundPolicyError(msg)
            local, sep, domain = cleaned.partition("@")
            if (
                not sep
                or not local
                or "@" in domain
                or "." not in domain
                or domain.startswith(".")
                or domain.endswith(".")
            ):
                msg = "recipient_email must be a valid single email address."
                raise OutboundPolicyError(msg)
            recipient_part = urllib.parse.quote(cleaned, safe="@.+-_")

    encoded_subject = urllib.parse.quote(subject, safe="")
    encoded_body = urllib.parse.quote(body, safe="")
    return f"mailto:{recipient_part}?subject={encoded_subject}&body={encoded_body}"


def _format_location_clause(signal: OutboundSignal) -> str:
    """Format a compact French location phrase from municipality and department."""
    city = _sanitize_prose_fragment(signal.municipality)
    dept = _sanitize_prose_fragment(signal.department_code)
    has_dept = bool(dept) and dept.upper() != "UNKNOWN"
    if city and has_dept:
        return f" à {city} ({dept})"
    if city:
        return f" à {city}"
    if has_dept:
        return f" (dép. {dept})"
    return ""


def _build_ocr_fact_summary(
    signal: OutboundSignal,
    *,
    include_ssp_signals: bool = False,
    compact: bool = False,
) -> str:
    """Build a compact parenthetical French summary strictly from catalog OCR facts."""
    category_label = _CATEGORY_LABELS_FR.get(
        signal.primary_category,
        _CATEGORY_LABELS_FR["OTHER"],
    )
    parts: list[str] = [category_label]

    if include_ssp_signals:
        if signal.be_command_required:
            parts.append("prescription d'un bureau d'études")
        if any("cessation" in reason.lower() for reason in signal.reasons):
            parts.append("cessation d'activité")

    if not compact and signal.nc_count > 0:
        nc_noun = "non-conformité" if signal.nc_count == 1 else "non-conformités"
        parts.append(f"{signal.nc_count} {nc_noun}")

    if signal.deadline_date is not None:
        parts.append(f"échéance au {_format_full_date_fr(signal.deadline_date)}")

    if not compact and signal.suspension_risk:
        parts.append("risque de suspension")

    return ", ".join(parts)


def _angle_b_site_context(signal: OutboundSignal) -> tuple[str, str]:
    """Return ``(email_context, dm_context)`` labels for an Angle B public example."""
    if "1510" in signal.rubriques:
        return ("entrepôt rubrique 1510", "entrepôt 1510")
    if "1511" in signal.rubriques:
        return ("entrepôt rubrique 1511", "entrepôt 1511")
    if signal.angle == "ANGLE_B_REIT_INSURANCE_1510":
        return ("site logistique 1510", "logistique 1510")
    if signal.is_seveso:
        if signal.seveso_status == "SEUIL_HAUT":
            return ("site Seveso seuil haut", "Seveso seuil haut")
        if signal.seveso_status == "SEUIL_BAS":
            return ("site Seveso seuil bas", "Seveso seuil bas")
        return ("site Seveso", "Seveso")
    if signal.enforcement_kind == "SANCTION":
        return ("site industriel ICPE", "sanction DREAL")
    if signal.is_ied:
        return ("installation IED", "IED")
    return ("site industriel ICPE", "site industriel")


def _resolve_angle_b_archetype(
    signal: OutboundSignal,
    matched_account: OutboundAccount | None,
) -> AccountArchetype:
    """Select the target archetype for Angle B personalization."""
    if matched_account is not None:
        return matched_account.archetype
    if signal.angle == "ANGLE_B_REIT_INSURANCE_1510":
        return "REIT_LOGISTICS"
    return "INSURANCE_BROKER"


def _compose_angle_a(
    signal: OutboundSignal,
    site_name: str,
    de_month_year: str,
) -> tuple[str, str, str]:
    """Compose Email subject, Email T1 body, and LinkedIn DM T1 for Angle A (HQ)."""
    act_email = _ENFORCEMENT_EMAIL_LABELS_FR.get(
        signal.enforcement_kind, "un arrêté préfectoral de mise en demeure"
    )
    act_dm = _ENFORCEMENT_DM_LABELS_FR.get(signal.enforcement_kind, "un arrêté préfectoral")
    cat_dm = _CATEGORY_SHORT_DM_FR.get(signal.primary_category, _CATEGORY_SHORT_DM_FR["OTHER"])
    location_clause = _format_location_clause(signal)

    # Guard against operator_mismatch: never project mismatched SIREN history onto catalog operator.
    multi_site_line = ""
    if not signal.operator_mismatch and signal.siren_distinct_sites_in_history >= 2:
        multi_site_line = (
            f"\n\nAu total, {signal.siren_distinct_sites_in_history} sites ICPE "
            "figurent dans l'historique public pour ce périmètre."
        )

    subject = f"Consolidation des échéances ICPE sur vos sites ({site_name})"

    def _render_email(location: str, fact_summary: str, multi_line: str) -> str:
        return (
            "Bonjour,\n\n"
            "En consolidant les actes ICPE publiés sur Géorisques, "
            f"j'ai relevé {act_email} {de_month_year} pour {site_name}{location} : "
            f"{fact_summary}.{multi_line}\n\n"
            "Suivre ces échéances DREAL et arrêtés de levée sur plusieurs sites "
            "sans relire chaque PDF préfectoral reste souvent manuel.\n\n"
            "Comment consolidez-vous ce suivi au niveau siège ?\n\n"
            "Je peux vous montrer en 15 min une vue structurée sur 5 SIRET de votre choix.\n\n"
            "Bien cordialement,\n"
            "Lucien"
        )

    email_t1 = _render_email(
        location_clause,
        _build_ocr_fact_summary(signal),
        multi_site_line,
    )
    if count_words(email_t1) > _EMAIL_T1_TARGET_WORDS:
        email_t1 = _render_email(
            "",
            _build_ocr_fact_summary(signal, compact=True),
            "",
        )

    dm_t1 = (
        "Bonjour,\n\n"
        f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE sur Géorisques. "
        f"J'ai relevé {act_dm} {de_month_year} pour {site_name} ({cat_dm}). "
        "Comment consolidez-vous au siège ces échéances DREAL sans relire chaque PDF préfectoral ? "
        "Ouvert à 15 min d'échange ?"
    )
    if count_words(dm_t1) > _LINKEDIN_DM_TARGET_WORDS:
        dm_t1 = (
            "Bonjour,\n\n"
            f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE sur Géorisques. "
            f"J'ai relevé {act_dm} {de_month_year} pour {site_name}. "
            "Comment suivez-vous au siège ces échéances DREAL ? "
            "Ouvert à 15 min d'échange ?"
        )
    return subject, email_t1, dm_t1


def _compose_angle_b(
    signal: OutboundSignal,
    site_name: str,
    de_month_year: str,
    matched_account: OutboundAccount | None,
) -> tuple[str, str, str]:
    """Compose Email subject, Email T1 body, and LinkedIn DM T1 for Angle B."""
    archetype = _resolve_angle_b_archetype(signal, matched_account)
    copy_spec = _ARCHETYPE_COPY[archetype]
    act_email = _ENFORCEMENT_EMAIL_LABELS_FR.get(
        signal.enforcement_kind, "un arrêté préfectoral de mise en demeure"
    )
    act_dm = _ENFORCEMENT_DM_LABELS_FR.get(signal.enforcement_kind, "un arrêté préfectoral")
    cat_dm = _CATEGORY_SHORT_DM_FR.get(signal.primary_category, _CATEGORY_SHORT_DM_FR["OTHER"])
    email_ctx, dm_ctx = _angle_b_site_context(signal)
    location_clause = _format_location_clause(signal)

    subject = copy_spec["subject"]

    def _render_email(location: str, fact_summary: str) -> str:
        return (
            "Bonjour,\n\n"
            f"À titre d'exemple public issu de Géorisques, {act_email} {de_month_year} "
            f"vise le site ICPE {site_name}{location} : {email_ctx}, {fact_summary}.\n\n"
            f"{copy_spec['pain']}\n\n"
            f"{copy_spec['question']}\n\n"
            "Si le sujet vous parle, je peux vous montrer en 15 min une extraction structurée "
            "sur 5 SIRET de votre choix.\n\n"
            "Bien cordialement,\n"
            "Lucien"
        )

    email_t1 = _render_email(location_clause, _build_ocr_fact_summary(signal))
    if count_words(email_t1) > _EMAIL_T1_TARGET_WORDS:
        email_t1 = _render_email("", _build_ocr_fact_summary(signal, compact=True))

    dm_t1 = (
        "Bonjour,\n\n"
        f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE publiés sur Géorisques. "
        f"À titre d'exemple public, {act_dm} {de_month_year} vise {site_name} "
        f"({dm_ctx}, {cat_dm}). {copy_spec['dm_question']} "
        "Ouvert à 15 min d'échange ?"
    )
    if count_words(dm_t1) > _LINKEDIN_DM_TARGET_WORDS:
        dm_t1 = (
            "Bonjour,\n\n"
            f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE sur Géorisques. "
            f"À titre d'exemple public, {act_dm} {de_month_year} vise {site_name} ({dm_ctx}). "
            f"{copy_spec['dm_question']}"
        )
    return subject, email_t1, dm_t1


def _compose_angle_c(
    signal: OutboundSignal,
    site_name: str,
    de_month_year: str,
) -> tuple[str, str, str]:
    """Compose Email subject, Email T1 body, and LinkedIn DM T1 for Angle C (SSP)."""
    act_email = _ENFORCEMENT_EMAIL_LABELS_FR.get(
        signal.enforcement_kind, "un arrêté préfectoral de mise en demeure"
    )
    act_dm = _ENFORCEMENT_DM_LABELS_FR.get(signal.enforcement_kind, "un arrêté préfectoral")
    cat_dm = _CATEGORY_SHORT_DM_FR.get(signal.primary_category, _CATEGORY_SHORT_DM_FR["OTHER"])
    location_clause = _format_location_clause(signal)

    dm_tags: list[str] = [cat_dm]
    if signal.be_command_required:
        dm_tags.append("bureau d'études")
    if any("cessation" in reason.lower() for reason in signal.reasons):
        dm_tags.append("cessation")
    ssp_dm_summary = ", ".join(dm_tags)

    subject = "Signaux DREAL sols et eaux souterraines sur Géorisques"

    def _render_email(location: str, fact_summary: str) -> str:
        return (
            "Bonjour,\n\n"
            f"À titre d'exemple public issu de Géorisques, {act_email} {de_month_year} "
            f"vise le site ICPE {site_name}{location} : {fact_summary}.\n\n"
            "Pour un cabinet SSP, repérer ces prescriptions DREAL dès publication sans relire "
            "chaque PDF préfectoral fait gagner du temps en Phase 1 et en veille commerciale.\n\n"
            "Comment votre équipe identifie-t-elle ces arrêtés sur votre zone ?\n\n"
            "Si utile, je peux vous montrer en 15 min un flux structuré par département "
            "ou SIRET.\n\n"
            "Bien cordialement,\n"
            "Lucien"
        )

    email_t1 = _render_email(
        location_clause,
        _build_ocr_fact_summary(signal, include_ssp_signals=True),
    )
    if count_words(email_t1) > _EMAIL_T1_TARGET_WORDS:
        email_t1 = _render_email(
            "",
            _build_ocr_fact_summary(signal, include_ssp_signals=True, compact=True),
        )

    dm_t1 = (
        "Bonjour,\n\n"
        f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE sur Géorisques. "
        f"À titre d'exemple public, {act_dm} {de_month_year} vise {site_name} "
        f"({ssp_dm_summary}). Comment votre cabinet SSP repère-t-il ces prescriptions DREAL "
        "sans relire les PDF préfectoraux ? Ouvert à 15 min d'échange ?"
    )
    if count_words(dm_t1) > _LINKEDIN_DM_TARGET_WORDS:
        dm_t1 = (
            "Bonjour,\n\n"
            f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE sur Géorisques. "
            f"À titre d'exemple public, {act_dm} {de_month_year} vise {site_name} ({cat_dm}). "
            "Comment votre cabinet SSP repère-t-il ces prescriptions DREAL ?"
        )
    return subject, email_t1, dm_t1


def _compose_watchlist_other(
    signal: OutboundSignal,
    site_name: str,
    de_month_year: str,
    matched_account: OutboundAccount | None,
) -> tuple[str, str, str]:
    """Compose safe public-example drafts for ``WATCHLIST_OTHER`` signals."""
    archetype: AccountArchetype = (
        matched_account.archetype if matched_account is not None else "OTHER"
    )
    copy_spec = _ARCHETYPE_COPY[archetype]
    act_email = _ENFORCEMENT_EMAIL_LABELS_FR.get(
        signal.enforcement_kind, "un arrêté préfectoral de mise en demeure"
    )
    act_dm = _ENFORCEMENT_DM_LABELS_FR.get(signal.enforcement_kind, "un arrêté préfectoral")
    cat_dm = _CATEGORY_SHORT_DM_FR.get(signal.primary_category, _CATEGORY_SHORT_DM_FR["OTHER"])
    location_clause = _format_location_clause(signal)

    subject = f"Veille des arrêtés ICPE publiés sur Géorisques ({site_name})"

    def _render_email(location: str, fact_summary: str) -> str:
        return (
            "Bonjour,\n\n"
            f"À titre d'exemple public issu de Géorisques, {act_email} {de_month_year} "
            f"vise le site ICPE {site_name}{location} : {fact_summary}.\n\n"
            f"{copy_spec['pain']}\n\n"
            f"{copy_spec['question']}\n\n"
            "Si utile, je peux vous montrer en 15 min une extraction structurée "
            "sur 5 SIRET de votre choix.\n\n"
            "Bien cordialement,\n"
            "Lucien"
        )

    email_t1 = _render_email(location_clause, _build_ocr_fact_summary(signal))
    if count_words(email_t1) > _EMAIL_T1_TARGET_WORDS:
        email_t1 = _render_email("", _build_ocr_fact_summary(signal, compact=True))

    dm_t1 = (
        "Bonjour,\n\n"
        f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE sur Géorisques. "
        f"À titre d'exemple public, {act_dm} {de_month_year} vise {site_name} ({cat_dm}). "
        f"{copy_spec['dm_question']} Ouvert à 15 min d'échange ?"
    )
    if count_words(dm_t1) > _LINKEDIN_DM_TARGET_WORDS:
        dm_t1 = (
            "Bonjour,\n\n"
            f"{LINKEDIN_DISAMBIGUATION_PREFIX} je structure les actes ICPE sur Géorisques. "
            f"À titre d'exemple public, {act_dm} {de_month_year} vise {site_name}. "
            f"{copy_spec['dm_question']}"
        )
    return subject, email_t1, dm_t1


def _compose_followup_r1(site_name: str, month_year: str) -> str:
    """Compose a link-free J+4 follow-up offering the free CSV diagnostic on reply."""
    return (
        "Bonjour,\n\n"
        "Je me permets une courte relance suite à mon message sur le suivi des arrêtés ICPE "
        f"({site_name}, {month_year}).\n\n"
        "Si vous souhaitez évaluer la couverture sur votre périmètre sans appel préalable, "
        "j'ai mis en place un diagnostic CSV gratuit par SIRET qui synthétise les mises en "
        "demeure et échéances publiées sur Géorisques.\n\n"
        "Souhaitez-vous que je vous envoie le lien pour le tester librement ?\n\n"
        "Bien cordialement,\n"
        "Lucien"
    )


def _compose_breakup() -> str:
    """Compose a concise, polite, link-free J+10 closing message."""
    return (
        "Bonjour,\n\n"
        "Je ne souhaite pas encombrer votre messagerie et je m'arrête donc ici pour le moment.\n\n"
        "Si le suivi structuré des arrêtés ICPE et des échéances DREAL devient prioritaire "
        "dans les prochains mois, je reste disponible sur simple réponse.\n\n"
        "Bonne continuation,\n"
        "Lucien"
    )


def generate_draft_bundle(
    signal: OutboundSignal,
    linkedin_search_url: str,
    *,
    matched_account: OutboundAccount | None = None,
    recipient_email: str | None = None,
    diagnostic_url: str = DEFAULT_DIAGNOSTIC_URL,
) -> OutboundDraftBundle:
    """Synthesize a linted French outbound draft bundle strictly from catalog OCR facts.

    Args:
        signal: Pre-extracted and scored ICPE enforcement signal.
        linkedin_search_url: Deterministic LinkedIn People Search URL for the lead.
        matched_account: Optional curated corporate account for Angle B/C tailoring.
        recipient_email: Optional validated recipient email for the ``mailto:`` launcher.
        diagnostic_url: Validated HTTPS diagnostic URL referenced by policy (Relance #1
            stays link-free by default and offers to send the link upon reply).

    Returns:
        Frozen ``OutboundDraftBundle`` with ``lint_passed`` and ``lint_errors`` populated.

    Raises:
        OutboundPolicyError: If ``recipient_email``, ``diagnostic_url``, or
            ``linkedin_search_url`` fails injection/scheme safety checks.
    """
    _validate_optional_https_url(diagnostic_url, field_name="diagnostic_url")
    validated_linkedin_url = _validate_optional_https_url(
        linkedin_search_url, field_name="linkedin_search_url"
    )

    # Always anchor display name on Géorisques catalog_site_name (never dinum_legal_name).
    site_name = _sanitize_site_name(signal.catalog_site_name)
    month_year = _format_month_year_fr(signal.act_date)
    de_month_year = _format_de_month_year_fr(signal.act_date)

    if signal.angle == "ANGLE_A_MULTI_SITE_HQ":
        email_subject, email_t1_body, linkedin_dm_t1 = _compose_angle_a(
            signal, site_name, de_month_year
        )
    elif signal.angle in ("ANGLE_B_REIT_INSURANCE_1510", "ANGLE_B_INSURANCE_LAW_IED"):
        email_subject, email_t1_body, linkedin_dm_t1 = _compose_angle_b(
            signal, site_name, de_month_year, matched_account
        )
    elif signal.angle == "ANGLE_C_SSP_DEMAND":
        email_subject, email_t1_body, linkedin_dm_t1 = _compose_angle_c(
            signal, site_name, de_month_year
        )
    else:
        email_subject, email_t1_body, linkedin_dm_t1 = _compose_watchlist_other(
            signal, site_name, de_month_year, matched_account
        )

    followup_r1_body = _compose_followup_r1(site_name, month_year)
    breakup_body = _compose_breakup()
    mailto_url = build_mailto_url(recipient_email, email_subject, email_t1_body)

    provisional = OutboundDraftBundle(
        email_subject=email_subject,
        email_t1_body=email_t1_body,
        linkedin_dm_t1=linkedin_dm_t1,
        followup_r1_body=followup_r1_body,
        breakup_body=breakup_body,
        mailto_url=mailto_url,
        linkedin_search_url=validated_linkedin_url,
        lint_passed=False,
        lint_errors=(),
    )
    lint_passed, lint_errors = lint_outbound_bundle(provisional, signal)
    return provisional.model_copy(
        update={
            "lint_passed": lint_passed,
            "lint_errors": lint_errors,
        }
    )


__all__ = [
    "DEFAULT_DIAGNOSTIC_URL",
    "build_mailto_url",
    "generate_draft_bundle",
]
