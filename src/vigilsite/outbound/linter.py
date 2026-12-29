"""Deterministic hard QA linter (v7) for VigilSite outbound draft bundles.

Enforces all 9 non-negotiable copy, deliverability, compliance, and anti-defamation
gates before any founder outbound draft can be presented in briefings or cockpit UI:

1. Zero links (``http://``, ``https://``, ``www.``, ``vigilsite.com``,
   ``georisques.gouv.fr``) in Touch #1 (``email_subject``, ``email_t1_body``,
   ``linkedin_dm_t1``).
2. Zero em-dashes (``\\u2014``) or en-dashes (``\\u2013``) across all message fields.
3. Zero bare French prose ampersands (``&``) outside ``signal.catalog_site_name``
   and ``signal.dinum_legal_name``.
4. Mandatory ``ICPE`` and ``Géorisques`` (case/accent-insensitive) double-anchor
   in both ``email_t1_body`` and ``linkedin_dm_t1``.
5. Mandatory ``"En parallèle de mon poste,"`` channel disambiguation present in
   ``linkedin_dm_t1`` and absent from ``email_t1_body`` (and ``email_subject``).
6. Zero fragile relative dates (``hier``, ``avant-hier``, ``demain``,
   ``cette semaine``, ``la semaine dernière``) in Touch #1, plus an explicit
   4-digit calendar year present in both ``email_t1_body`` and ``linkedin_dm_t1``.
7. Strict word budgets: ``linkedin_dm_t1 <= 65`` words and
   ``email_t1_body <= 125`` words.
8. Zero private consultancy leakage: none of ``signal.private_named_consultancies``
   (whole-word, case/accent-insensitive) may appear in any message field.
9. Zero incidental PII (``@`` or French phone numbers) in any message field.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Final

from vigilsite.outbound.models import OutboundDraftBundle, OutboundSignal

LINKEDIN_DM_T1_MAX_WORDS: Final[int] = 65
EMAIL_T1_MAX_WORDS: Final[int] = 125
LINKEDIN_DISAMBIGUATION_PREFIX: Final[str] = "En parallèle de mon poste,"
_LINKEDIN_DISAMBIGUATION_FOLDED: Final[str] = "en parallele de mon poste"

_LINK_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:https?://|www\.|vigilsite\.com|georisques\.gouv\.fr)",
    re.IGNORECASE,
)
_FORBIDDEN_DASHES: Final[tuple[str, str]] = ("\u2014", "\u2013")
_ICPE_RE: Final[re.Pattern[str]] = re.compile(r"\bicpe\b")
_GEORISQUES_RE: Final[re.Pattern[str]] = re.compile(r"\bgeorisques\b")
_RELATIVE_DATE_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:avant[\s-]hier|hier|demain|cette semaine|la semaine derniere)\b"
)
# Matches explicit calendar years (1900-2099) without matching ICPE rubriques like 1510 or 2712.
_EXPLICIT_YEAR_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:19|20)\d{2}\b")
# Matches French local (0X...) and international (+33 / 0033) phone numbers with or without
# separators, while avoiding false positives on 14-digit SIRETs or 8-digit dates.
_FRENCH_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:(?:\+|00)33[\s.-]*(?:\(0\)[\s.-]*)?[1-9](?:[\s.-]?\d{2}){4}"
    r"|0[1-9](?:[\s.-]?\d{2}){4})(?!\d)"
)
_WHITESPACE_RE: Final[re.Pattern[str]] = re.compile(r"\s+")


def _fold_text(value: str) -> str:
    """Normalize text to accent-stripped, whitespace-collapsed lowercase ASCII-like form."""
    decomposed = unicodedata.normalize("NFKD", value)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return _WHITESPACE_RE.sub(" ", stripped).strip().lower()


def count_words(text: str) -> int:
    """Count whitespace-delimited words in a message body.

    Args:
        text: Plain-text message string.

    Returns:
        Number of whitespace-separated tokens.
    """
    return len(text.split())


def _allowed_entity_names(signal: OutboundSignal) -> tuple[str, ...]:
    """Collect exact and normalized company names allowed to retain literal ampersands."""
    candidates: list[str] = []
    for raw_name in (signal.catalog_site_name, signal.dinum_legal_name):
        if raw_name is None:
            continue
        cleaned = raw_name.strip()
        if len(cleaned) < 2 or not any(ch.isalnum() for ch in cleaned):
            continue
        collapsed = _WHITESPACE_RE.sub(" ", cleaned)
        dash_normalized = collapsed.replace("\u2014", "-").replace("\u2013", "-")
        for variant in (cleaned, collapsed, dash_normalized):
            if variant and variant not in candidates:
                candidates.append(variant)
    candidates.sort(key=len, reverse=True)
    return tuple(candidates)


def _mask_allowed_entity_names(text: str, allowed_names: tuple[str, ...]) -> str:
    """Mask occurrences of allow-listed company names before checking for prose ampersands."""
    masked = text
    for name in allowed_names:
        masked = re.sub(re.escape(name), " ", masked, flags=re.IGNORECASE)
    return masked


def _contains_private_consultancy(folded_text: str, firm: str) -> bool:
    """Check whole-word case/accent-insensitive occurrence of a private consultancy name."""
    folded_firm = _fold_text(firm)
    if not folded_firm:
        return False
    pattern = re.compile(r"(?<![a-z0-9])" + re.escape(folded_firm) + r"(?![a-z0-9])")
    return pattern.search(folded_text) is not None


def lint_outbound_bundle(
    bundle: OutboundDraftBundle,
    signal: OutboundSignal,
) -> tuple[bool, tuple[str, ...]]:
    """Run all 9 hard VigilSite outbound QA rules against a draft bundle.

    Args:
        bundle: Synthesized outbound draft bundle to inspect.
        signal: Ground-truth ICPE enforcement signal backing the bundle.

    Returns:
        Two-tuple ``(lint_passed, lint_errors)`` where ``lint_passed`` is ``True``
        only when ``lint_errors`` is empty.
    """
    errors: list[str] = []
    all_fields: tuple[tuple[str, str], ...] = (
        ("email_subject", bundle.email_subject),
        ("email_t1_body", bundle.email_t1_body),
        ("linkedin_dm_t1", bundle.linkedin_dm_t1),
        ("followup_r1_body", bundle.followup_r1_body),
        ("breakup_body", bundle.breakup_body),
    )
    t1_fields: tuple[tuple[str, str], ...] = (
        ("email_subject", bundle.email_subject),
        ("email_t1_body", bundle.email_t1_body),
        ("linkedin_dm_t1", bundle.linkedin_dm_t1),
    )
    t1_bodies: tuple[tuple[str, str], ...] = (
        ("email_t1_body", bundle.email_t1_body),
        ("linkedin_dm_t1", bundle.linkedin_dm_t1),
    )

    # Rule 1: Zero links on Touch #1.
    for field_name, text in t1_fields:
        if _LINK_RE.search(text) is not None:
            errors.append(f"rule1_t1_link_forbidden:{field_name}")

    # Rule 2 & Rule 3 & Rule 9: Global punctuation, ampersand, and zero-PII checks.
    allowed_names = _allowed_entity_names(signal)
    for field_name, text in all_fields:
        if any(dash in text for dash in _FORBIDDEN_DASHES):
            errors.append(f"rule2_em_or_en_dash_forbidden:{field_name}")

        masked_text = _mask_allowed_entity_names(text, allowed_names)
        if "&" in masked_text:
            errors.append(f"rule3_prose_ampersand_forbidden:{field_name}")

        if "@" in text:
            errors.append(f"rule9_pii_at_symbol_forbidden:{field_name}")
        if _FRENCH_PHONE_RE.search(text) is not None:
            errors.append(f"rule9_pii_phone_forbidden:{field_name}")

    # Rule 4: Mandatory ICPE + Géorisques double-anchor in both Touch #1 bodies.
    for field_name, text in t1_bodies:
        folded = _fold_text(text)
        if _ICPE_RE.search(folded) is None:
            errors.append(f"rule4_missing_icpe_anchor:{field_name}")
        if _GEORISQUES_RE.search(folded) is None:
            errors.append(f"rule4_missing_georisques_anchor:{field_name}")

    # Rule 5: LinkedIn channel disambiguation strictly in LinkedIn DM, never in Email.
    if LINKEDIN_DISAMBIGUATION_PREFIX not in bundle.linkedin_dm_t1:
        errors.append("rule5_missing_linkedin_disambiguation:linkedin_dm_t1")
    if _LINKEDIN_DISAMBIGUATION_FOLDED in _fold_text(bundle.email_t1_body):
        errors.append("rule5_linkedin_disambiguation_leaked:email_t1_body")
    if _LINKEDIN_DISAMBIGUATION_FOLDED in _fold_text(bundle.email_subject):
        errors.append("rule5_linkedin_disambiguation_leaked:email_subject")

    # Rule 6: Zero fragile relative dates in T1 + explicit 4-digit year in both T1 bodies.
    for field_name, text in t1_fields:
        if _RELATIVE_DATE_RE.search(_fold_text(text)) is not None:
            errors.append(f"rule6_relative_date_forbidden:{field_name}")
    for field_name, text in t1_bodies:
        if _EXPLICIT_YEAR_RE.search(text) is None:
            errors.append(f"rule6_missing_explicit_year:{field_name}")

    # Rule 7: Strict word budgets on Touch #1.
    dm_words = count_words(bundle.linkedin_dm_t1)
    if dm_words > LINKEDIN_DM_T1_MAX_WORDS:
        errors.append(
            f"rule7_linkedin_dm_word_budget_exceeded:{dm_words}>{LINKEDIN_DM_T1_MAX_WORDS}"
        )
    email_words = count_words(bundle.email_t1_body)
    if email_words > EMAIL_T1_MAX_WORDS:
        errors.append(f"rule7_email_t1_word_budget_exceeded:{email_words}>{EMAIL_T1_MAX_WORDS}")

    # Rule 8: Zero private consultancy leakage across all message fields.
    if signal.private_named_consultancies:
        for field_name, text in all_fields:
            folded = _fold_text(text)
            for firm in signal.private_named_consultancies:
                if _contains_private_consultancy(folded, firm):
                    errors.append(f"rule8_private_consultancy_leak:{field_name}")
                    break

    return (len(errors) == 0, tuple(errors))


__all__ = [
    "EMAIL_T1_MAX_WORDS",
    "LINKEDIN_DISAMBIGUATION_PREFIX",
    "LINKEDIN_DM_T1_MAX_WORDS",
    "count_words",
    "lint_outbound_bundle",
]
