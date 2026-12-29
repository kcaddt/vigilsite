"""Zero-EUR corporate enrichment, passive MX gateway audit, and LinkedIn search links.

Provides three strictly passive, zero-scraping enrichment primitives for
VigilSite's automated outbound workflow:
1. DINUM ``recherche-entreprises.api.gouv.fr`` corporate profile lookup via
   ``httpx`` bounded to ``<= 4.5 req/s`` with 30-day cache support and strict
   personal-PII exclusion.
2. Passive DNS MX gateway classification via Cloudflare DoH JSON
   (``https://cloudflare-dns.com/dns-query``) to route ``MAILINBLACK``,
   ``PROOFPOINT``, and ``MIMECAST`` domains to ``LINKEDIN_FIRST``.
3. Deterministic, zero-scraping LinkedIn People Search URL synthesis tailored
   to each outbound angle or curated account archetype.
"""

from __future__ import annotations

import logging
import re
import time
import unicodedata
from collections.abc import Callable, Sequence
from datetime import date
from typing import Any, Final
from urllib.parse import quote

import httpx
from pydantic import BaseModel, ConfigDict, Field

from vigilsite.outbound.models import (
    DOMAIN_PATTERN,
    AccountArchetype,
    MxGatewayType,
    OutboundAccount,
    OutboundAngle,
    OutboundSignal,
    RecommendedChannel,
)

logger = logging.getLogger(__name__)

RECHERCHE_ENTREPRISES_URL: Final[str] = "https://recherche-entreprises.api.gouv.fr/search"
CLOUDFLARE_DOH_URL: Final[str] = "https://cloudflare-dns.com/dns-query"
LINKEDIN_PEOPLE_SEARCH_BASE: Final[str] = "https://www.linkedin.com/search/results/people/"
DEFAULT_USER_AGENT: Final[str] = "vigilsite-outbound/0.1 (open-data-etalab-v2)"

# Hard rate-limit floor keeping DINUM lookups strictly <= 4.5 req/s (~4.35 req/s).
DINUM_MIN_INTERVAL_S: Final[float] = 0.23
DINUM_CACHE_TTL_DAYS: Final[int] = 30
DEFAULT_HTTP_TIMEOUT_S: Final[float] = 10.0

_SIREN_RE: Final[re.Pattern[str]] = re.compile(r"^\d{9}$")
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_WHITESPACE_RE: Final[re.Pattern[str]] = re.compile(r"\s+")
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_FRENCH_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:\+33\s*[1-9](?:[\s.-]?\d{2}){4}|0[1-9](?:[\s.-]\d{2}){4})(?!\d)"
)

# Corporate executive roles eligible for parent-holding extraction.
# Explicitly excludes statutory auditors (Commissaire aux comptes) and
# non-executive supervisory boards (Conseil de surveillance).
_PARENT_EXEC_ROLES: Final[tuple[str, ...]] = (
    "president",
    "gerant",
    "associe indefiniment responsable",
    "directeur general",
)
_PARENT_EXCLUDED_ROLES: Final[tuple[str, ...]] = (
    "commissaire",
    "conseil de surveillance",
)

# Anti-spam / challenge-response gateways where cold email should defer to LinkedIn.
_LINKEDIN_FIRST_GATEWAYS: Final[frozenset[MxGatewayType]] = frozenset(
    {"MAILINBLACK", "PROOFPOINT", "MIMECAST"}
)

# Angles targeting external B2B intermediaries (REITs, insurers, law firms, SSP
# consultancies) where uncurated leads must search segment roles rather than the
# industrial plant's site name.
SEGMENT_ONLY_ANGLES: Final[frozenset[OutboundAngle]] = frozenset(
    {
        "ANGLE_B_REIT_INSURANCE_1510",
        "ANGLE_B_INSURANCE_LAW_IED",
        "ANGLE_C_SSP_DEMAND",
    }
)

_ANGLE_SEGMENT_LINKEDIN_QUERIES: Final[dict[OutboundAngle, str]] = {
    "ANGLE_B_REIT_INSURANCE_1510": (
        '("Asset Manager" OR "Directeur Technique") "logistique" France'
    ),
    "ANGLE_B_INSURANCE_LAW_IED": (
        '("Risques Industriels" OR "Souscripteur IARD" OR "Avocat Environnement") France'
    ),
    "ANGLE_C_SSP_DEMAND": '("Directeur Technique" OR "Sites et Sols Pollués") France',
}

_ANGLE_LINKEDIN_ROLE_QUERIES: Final[dict[OutboundAngle, str]] = {
    "ANGLE_A_MULTI_SITE_HQ": '(Directeur HSE OR Directeur QHSE OR "Directeur Environnement")',
    "ANGLE_C_SSP_DEMAND": '("Directeur Technique" OR "Sites et Sols Pollués")',
    "ANGLE_B_REIT_INSURANCE_1510": '("Asset Manager" OR "Directeur Technique") "logistique"',
    "ANGLE_B_INSURANCE_LAW_IED": (
        '("Risques Industriels" OR "Souscripteur IARD" OR "Avocat Environnement")'
    ),
    "WATCHLIST_OTHER": "(Directeur HSE OR QHSE OR Environnement)",
}

_PARENTHETICAL_RE: Final[re.Pattern[str]] = re.compile(r"\s*\([^)]*\)")
_TRAILING_PARENTHETICAL_RE: Final[re.Pattern[str]] = re.compile(r"\s*\([^)]*\)\s*$")
_TRAILING_DASH_SITE_RE: Final[re.Pattern[str]] = re.compile(r"\s+[-–—]\s+.*$")
_TRAILING_LEGAL_FORM_RE: Final[re.Pattern[str]] = re.compile(
    r"""
    (?:(?:[\s,]+|\s+-\s+)
        (?:
            soci[eé]t[eé]\s+coop[eé]rative\s+agricole
            | soc\.?\s+coop\.?\s+agricole
            | st[eé]\.?\s+coop\.?\s+agricole
            | coop[eé]rative\s+agricole
            | coop\.?\s+agricole
            | soci[eé]t[eé]\s+par\s+actions\s+simplifi[eé]e\s+unipersonnelle
            | soci[eé]t[eé]\s+par\s+actions\s+simplifi[eé]e
            | soci[eé]t[eé]\s+[aà]\s+responsabilit[eé]\s+limit[eé]e
            | soci[eé]t[eé]\s+en\s+commandite\s+par\s+actions
            | soci[eé]t[eé]\s+en\s+commandite\s+simple
            | soci[eé]t[eé]\s+en\s+nom\s+collectif
            | soci[eé]t[eé]\s+anonyme
            | soci[eé]t[eé]\s+civile(?:\s+immobili[eè]re)?
            | groupement\s+d['\s]int[eé]r[eê]t\s+[eé]conomique
            | s\.?a\.?s\.?u\.?
            | s\.?a\.?r\.?l\.?
            | e\.?u\.?r\.?l\.?
            | s\.?e\.?l\.?a\.?r\.?l\.?
            | s\.?c\.?o\.?p\.?
            | s\.?i\.?c\.?a\.?
            | g\.?a\.?e\.?c\.?
            | e\.?a\.?r\.?l\.?
            | s\.?a\.?s\.?
            | s\.?c\.?a\.?
            | s\.?c\.?s\.?
            | s\.?n\.?c\.?
            | s\.?c\.?i\.?
            | g\.?i\.?e\.?
            | s\.?a\.?
            | s\.?e\.?
        )
    )\s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)

_ARCHETYPE_LINKEDIN_ROLE_QUERIES: Final[dict[AccountArchetype, str]] = {
    "SSP": '(Directeur Technique OR "Sites et Sols Pollués" OR "Directeur Environnement")',
    "INSURANCE_BROKER": (
        '("Risques Industriels" OR "Souscripteur Environnement" OR "Dommages aux Biens")'
    ),
    "REIT_LOGISTICS": '("Asset Manager" OR "Directeur Technique" OR "Directeur Immobilier")',
    "EHS_ESG_SAAS": '(VP Product OR "Head of Product" OR CTO OR CEO)',
    "ENV_LAW": '("Avocat Environnement" OR "Droit Public" OR "Droit de l environnement")',
    "OTHER": "(Directeur HSE OR QHSE OR Environnement)",
}


class DinumCorporateProfile(BaseModel):
    """Zero-PII corporate entity profile fetched from ``recherche-entreprises.api.gouv.fr``."""

    model_config = ConfigDict(frozen=True)

    siren: str = Field(min_length=9, max_length=9)
    nom_complet: str | None = None
    nature_juridique: str | None = None
    categorie_entreprise: str | None = None
    nombre_etablissements_ouverts: int | None = Field(default=None, ge=0)
    activite_principale: str | None = None
    etat_administratif: str | None = None
    parent_company_name: str | None = None
    is_individual_enterprise: bool = False
    is_public_entity: bool = False


class MxAuditResult(BaseModel):
    """Result of passive DNS MX gateway classification for one corporate domain."""

    model_config = ConfigDict(frozen=True)

    domain: str | None = None
    mx_gateway: MxGatewayType = "UNKNOWN"
    recommended_channel: RecommendedChannel = "EMAIL_OR_LINKEDIN"
    mx_hosts: tuple[str, ...] = ()


def normalize_ascii_text(text: str) -> str:
    """Fold accented French text to lowercase ASCII with collapsed whitespace.

    Args:
        text: Input string.

    Returns:
        Lowercase ASCII text with runs of whitespace normalized to single spaces.
    """
    folded = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()
    return _WHITESPACE_RE.sub(" ", folded).strip()


def strip_incidental_pii(text: str) -> str:
    """Redact incidental email addresses and formatted French phone numbers.

    Args:
        text: Free-text string extracted from public records or PDFs.

    Returns:
        Sanitized string with email addresses and phone numbers replaced.
    """
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    cleaned = _FRENCH_PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    return cleaned


def normalize_domain_name(domain: str | None) -> str | None:
    """Validate and normalize a corporate hostname against ``DOMAIN_PATTERN``.

    Args:
        domain: Untrusted domain string or ``None``.

    Returns:
        Lowercase validated hostname stripped of trailing dot, or ``None`` if invalid.
    """
    if domain is None:
        return None
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or DOMAIN_PATTERN.fullmatch(cleaned) is None:
        return None
    return cleaned


def extract_corporate_parent(dirigeants: Any) -> str | None:
    """Extract the first corporate executive parent name without retaining personal PII.

    Selects only ``personne morale`` executives (``Président``, ``Gérant``,
    ``Associé indéfiniment responsable``, ``Directeur général``) while explicitly
    ignoring natural persons, statutory auditors (``Commissaire``), and
    supervisory boards (``Conseil de surveillance``).

    Args:
        dirigeants: Raw ``dirigeants`` array from DINUM API response.

    Returns:
        Sanitized corporate parent denomination, or ``None`` if none qualifies.
    """
    if not isinstance(dirigeants, list):
        return None
    for entry in dirigeants:
        if not isinstance(entry, dict):
            continue
        if normalize_ascii_text(str(entry.get("type_dirigeant") or "")) != "personne morale":
            continue
        qualite = normalize_ascii_text(str(entry.get("qualite") or ""))
        if any(excluded in qualite for excluded in _PARENT_EXCLUDED_ROLES):
            continue
        if not any(role in qualite for role in _PARENT_EXEC_ROLES):
            continue
        denomination = str(entry.get("denomination") or "").strip()
        if denomination:
            return strip_incidental_pii(denomination)
    return None


def _parse_iso_date(raw: str | None) -> date | None:
    """Parse strict ``YYYY-MM-DD`` calendar date strings."""
    if not raw or _ISO_DATE_RE.match(raw) is None:
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def _profile_from_dinum_payload(
    siren: str,
    payload: dict[str, Any],
) -> DinumCorporateProfile | None:
    """Parse a DINUM search JSON response into a zero-PII ``DinumCorporateProfile``."""
    results = payload.get("results")
    if not isinstance(results, list) or not results or not isinstance(results[0], dict):
        return None
    top = results[0]

    nature_raw = str(top.get("nature_juridique") or "").strip() or None
    cat_raw = str(top.get("categorie_entreprise") or "").strip() or None
    open_raw = top.get("nombre_etablissements_ouverts")
    open_est = (
        open_raw
        if isinstance(open_raw, int) and not isinstance(open_raw, bool) and open_raw >= 0
        else None
    )
    nom_raw = str(top.get("nom_complet") or "").strip() or None
    resolved_siren = str(top.get("siren") or siren).strip()
    if _SIREN_RE.fullmatch(resolved_siren) is None:
        resolved_siren = siren

    is_ei = nature_raw == "1000"
    is_public = bool(nature_raw and nature_raw.startswith("7")) or resolved_siren.startswith(
        ("1", "2")
    )

    return DinumCorporateProfile(
        siren=resolved_siren,
        nom_complet=None if is_ei else (strip_incidental_pii(nom_raw) if nom_raw else None),
        nature_juridique=nature_raw,
        categorie_entreprise=cat_raw,
        nombre_etablissements_ouverts=open_est,
        activite_principale=str(top.get("activite_principale") or "").strip() or None,
        etat_administratif=str(top.get("etat_administratif") or "").strip() or None,
        parent_company_name=extract_corporate_parent(top.get("dirigeants")),
        is_individual_enterprise=is_ei,
        is_public_entity=is_public,
    )


class DinumEnricher:
    """Rate-limited, cache-aware DINUM corporate enricher over ``httpx``.

    Enforces a minimum inter-request spacing of ``>= 0.23 s`` (``<= 4.5 req/s``)
    and supports both an in-memory 30-day dictionary cache and external cache
    callbacks (such as ``OutboundRepository.get_dinum_cache`` / ``set_dinum_cache``).
    """

    def __init__(
        self,
        *,
        http_client: httpx.Client | None = None,
        timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        min_interval_s: float = DINUM_MIN_INTERVAL_S,
        cache_ttl_days: int = DINUM_CACHE_TTL_DAYS,
        cache: dict[str, dict[str, Any]] | None = None,
        cache_getter: Callable[[str, date, int], dict[str, Any] | None] | None = None,
        cache_setter: Callable[[str, dict[str, Any], date], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        """Initialize the DINUM enricher.

        Args:
            http_client: Optional caller-managed ``httpx.Client`` (ideal for mocks).
            timeout_s: Request timeout in seconds when creating an internal client.
            min_interval_s: Minimum seconds between live DINUM requests (clamped to
                ``>= DINUM_MIN_INTERVAL_S`` when positive).
            cache_ttl_days: Cache expiry window in days (default 30).
            cache: Optional mutable dict ``{siren: {"cached_at": "YYYY-MM-DD", "profile": ...}}``.
            cache_getter: Optional external cache reader ``(siren, as_of_date, ttl_days)``.
            cache_setter: Optional external cache writer ``(siren, profile_dict, cached_at)``.
            clock: Monotonic clock callable for deterministic rate-limit testing.
            sleeper: Sleep callable for deterministic rate-limit testing.
        """
        self._owns_client = http_client is None
        self._client = (
            http_client
            if http_client is not None
            else httpx.Client(
                timeout=timeout_s,
                headers={"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"},
            )
        )
        # Never allow live spacing faster than the 4.5 req/s ceiling unless explicitly 0 (tests).
        self._min_interval_s = (
            max(min_interval_s, DINUM_MIN_INTERVAL_S) if min_interval_s > 0.0 else 0.0
        )
        self._cache_ttl_days = max(1, cache_ttl_days)
        self._cache = cache if cache is not None else {}
        self._cache_getter = cache_getter
        self._cache_setter = cache_setter
        self._clock = clock
        self._sleeper = sleeper
        self._last_request_ts: float | None = None

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` if owned by this instance."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> DinumEnricher:
        """Enter context manager."""
        return self

    def __exit__(self, *_exc_info: object) -> None:
        """Exit context manager and close owned HTTP resources."""
        self.close()

    def _read_cache(self, siren: str, as_of_date: date) -> DinumCorporateProfile | None:
        """Return a fresh cached profile if present in external or dict cache."""
        if self._cache_getter is not None:
            raw = self._cache_getter(siren, as_of_date, self._cache_ttl_days)
            if isinstance(raw, dict):
                try:
                    return DinumCorporateProfile.model_validate(raw)
                except ValueError:
                    return None

        entry = self._cache.get(siren)
        if not isinstance(entry, dict):
            return None
        cached_at = _parse_iso_date(str(entry.get("cached_at") or ""))
        if cached_at is None:
            return None
        age_days = (as_of_date - cached_at).days
        if age_days < 0 or age_days > self._cache_ttl_days:
            return None
        raw_profile = entry.get("profile")
        if not isinstance(raw_profile, dict):
            return None
        try:
            return DinumCorporateProfile.model_validate(raw_profile)
        except ValueError:
            return None

    def _write_cache(self, profile: DinumCorporateProfile, as_of_date: date) -> None:
        """Store a profile in both the dict cache and external cache setter if configured."""
        serialized = profile.model_dump(mode="json")
        self._cache[profile.siren] = {
            "cached_at": as_of_date.isoformat(),
            "profile": serialized,
        }
        if self._cache_setter is not None:
            self._cache_setter(profile.siren, serialized, as_of_date)

    def _throttle(self) -> None:
        """Sleep if needed to respect the ``<= 4.5 req/s`` DINUM rate limit."""
        if self._min_interval_s <= 0.0:
            return
        now = self._clock()
        if self._last_request_ts is not None:
            elapsed = now - self._last_request_ts
            remaining = self._min_interval_s - elapsed
            if remaining > 0.0:
                self._sleeper(remaining)
        self._last_request_ts = self._clock()

    def enrich_siren(
        self,
        siren: str | None,
        *,
        as_of_date: date | None = None,
    ) -> DinumCorporateProfile | None:
        """Resolve a 9-digit SIREN into a zero-PII ``DinumCorporateProfile``.

        Args:
            siren: 9-digit French SIREN string, or ``None``.
            as_of_date: Reference calendar date for 30-day cache TTL checks.

        Returns:
            ``DinumCorporateProfile`` or ``None`` if unavailable or on transient error.
        """
        if not siren or _SIREN_RE.fullmatch(siren) is None:
            return None
        ref_date = as_of_date or date.today()

        cached = self._read_cache(siren, ref_date)
        if cached is not None:
            return cached

        self._throttle()
        try:
            response = self._client.get(
                RECHERCHE_ENTREPRISES_URL,
                params={"q": siren, "per_page": 1},
            )
            if response.status_code != 200:
                logger.warning(
                    "DINUM enrichment returned HTTP %s for SIREN %s",
                    response.status_code,
                    siren,
                )
                return None
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("DINUM enrichment failed for SIREN %s: %s", siren, exc)
            return None

        if not isinstance(payload, dict):
            return None
        profile = _profile_from_dinum_payload(siren, payload)
        if profile is not None:
            self._write_cache(profile, ref_date)
        return profile


def _host_matches_suffix(host: str, suffix: str) -> bool:
    """Return True when ``host`` equals ``suffix`` or is a subdomain of ``suffix``."""
    return host == suffix or host.endswith(f".{suffix}")


def classify_mx_hosts(mx_hosts: Sequence[str]) -> MxGatewayType:
    """Classify normalized MX exchange hostnames into a ``MxGatewayType``.

    Applies strict anti-spam gateway precedence so domains protected by
    Mailinblack, Proofpoint, or Mimecast are never misclassified as direct
    Google Workspace or Microsoft 365 targets when secondary MX records exist.

    Args:
        mx_hosts: Sequence of MX exchange hostnames (e.g. ``mx.mailinblack.com``).

    Returns:
        Classified :data:`MxGatewayType` literal.
    """
    normalized: list[str] = []
    for raw in mx_hosts:
        cleaned = raw.strip().lower().rstrip(".")
        if cleaned and cleaned != ".":
            normalized.append(cleaned)
    if not normalized:
        return "UNKNOWN"

    if any(_host_matches_suffix(h, "mailinblack.com") for h in normalized):
        return "MAILINBLACK"
    if any(
        _host_matches_suffix(h, "pphosted.com") or _host_matches_suffix(h, "proofpoint.com")
        for h in normalized
    ):
        return "PROOFPOINT"
    if any(_host_matches_suffix(h, "mimecast.com") for h in normalized):
        return "MIMECAST"
    if any(
        _host_matches_suffix(h, "google.com") or _host_matches_suffix(h, "googlemail.com")
        for h in normalized
    ):
        return "GOOGLE"
    if any(
        _host_matches_suffix(h, "protection.outlook.com") or _host_matches_suffix(h, "outlook.com")
        for h in normalized
    ):
        return "MICROSOFT_365"
    return "OTHER"


def recommended_channel_for_mx(mx_gateway: MxGatewayType) -> RecommendedChannel:
    """Return ``LINKEDIN_FIRST`` for strict anti-spam gateways, else ``EMAIL_OR_LINKEDIN``.

    Args:
        mx_gateway: Classified MX gateway type.

    Returns:
        Recommended primary outreach channel.
    """
    if mx_gateway in _LINKEDIN_FIRST_GATEWAYS:
        return "LINKEDIN_FIRST"
    return "EMAIL_OR_LINKEDIN"


def _extract_mx_hosts_from_doh_payload(payload: dict[str, Any]) -> tuple[str, ...]:
    """Parse MX exchange hostnames from a Cloudflare DoH JSON response."""
    if payload.get("Status") != 0:
        return ()
    answers = payload.get("Answer")
    if not isinstance(answers, list):
        return ()

    hosts: list[str] = []
    seen: set[str] = set()
    for record in answers:
        if not isinstance(record, dict):
            continue
        rec_type = record.get("type")
        if rec_type not in (15, "MX"):
            continue
        data = str(record.get("data") or "").strip()
        if not data:
            continue
        parts = data.split()
        exchange = parts[-1].strip().lower().rstrip(".")
        if not exchange or exchange == "." or exchange in seen:
            continue
        seen.add(exchange)
        hosts.append(exchange)
    return tuple(hosts)


def audit_domain_mx_gateway(
    domain: str | None,
    *,
    http_client: httpx.Client | None = None,
    timeout_s: float = 5.0,
) -> MxAuditResult:
    """Passively audit a corporate domain's MX gateway via Cloudflare DoH JSON.

    Strictly validates ``domain`` against ``DOMAIN_PATTERN`` before issuing an
    HTTPS request to ``https://cloudflare-dns.com/dns-query``. Never raises on
    transient DNS/network errors; fails safely to ``UNKNOWN``.

    Args:
        domain: Corporate domain name to audit (e.g. ``acme.fr``).
        http_client: Optional caller-managed ``httpx.Client`` (ideal for mocks).
        timeout_s: Request timeout in seconds when creating an internal client.

    Returns:
        ``MxAuditResult`` with ``mx_gateway``, ``recommended_channel``, and parsed hosts.
    """
    normalized = normalize_domain_name(domain)
    if normalized is None:
        return MxAuditResult(
            domain=None,
            mx_gateway="UNKNOWN",
            recommended_channel="EMAIL_OR_LINKEDIN",
            mx_hosts=(),
        )

    owns_client = http_client is None
    client = (
        http_client
        if http_client is not None
        else httpx.Client(
            timeout=timeout_s,
            headers={"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/dns-json"},
        )
    )
    try:
        response = client.get(
            CLOUDFLARE_DOH_URL,
            params={"name": normalized, "type": "MX"},
            headers={"Accept": "application/dns-json"},
        )
        if response.status_code != 200:
            logger.warning(
                "Cloudflare DoH MX query returned HTTP %s for domain %s",
                response.status_code,
                normalized,
            )
            return MxAuditResult(
                domain=normalized,
                mx_gateway="UNKNOWN",
                recommended_channel="EMAIL_OR_LINKEDIN",
                mx_hosts=(),
            )
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Cloudflare DoH MX query failed for domain %s: %s", normalized, exc)
        return MxAuditResult(
            domain=normalized,
            mx_gateway="UNKNOWN",
            recommended_channel="EMAIL_OR_LINKEDIN",
            mx_hosts=(),
        )
    finally:
        if owns_client:
            client.close()

    if not isinstance(payload, dict):
        return MxAuditResult(
            domain=normalized,
            mx_gateway="UNKNOWN",
            recommended_channel="EMAIL_OR_LINKEDIN",
            mx_hosts=(),
        )

    mx_hosts = _extract_mx_hosts_from_doh_payload(payload)
    gateway = classify_mx_hosts(mx_hosts)
    return MxAuditResult(
        domain=normalized,
        mx_gateway=gateway,
        recommended_channel=recommended_channel_for_mx(gateway),
        mx_hosts=mx_hosts,
    )


def _sanitize_search_fragment(value: str, *, max_length: int = 100) -> str:
    """Strip quotes and control characters from a LinkedIn search term."""
    no_ctrl = "".join(" " if ord(ch) < 32 or ch == '"' else ch for ch in value)
    collapsed = _WHITESPACE_RE.sub(" ", no_ctrl).strip()
    return collapsed[:max_length].strip()


def _has_meaningful_remainder(candidate: str) -> bool:
    """Return True when ``candidate`` retains at least two alphanumeric characters."""
    return sum(ch.isalnum() for ch in candidate) >= 2


def _strip_trailing_legal_forms(text: str) -> str:
    """Iteratively remove trailing French corporate legal forms from a company name."""
    current = text.strip(" ,-")
    while True:
        updated = _TRAILING_LEGAL_FORM_RE.sub("", current).strip(" ,-")
        if updated == current or not _has_meaningful_remainder(updated):
            break
        current = updated
    return current


def clean_company_name_for_search(signal: OutboundSignal) -> str:
    """Derive a clean HQ company name for LinkedIn search without plant-level suffixes.

    When ``not signal.operator_mismatch`` and ``signal.dinum_legal_name`` is
    present, uses the DINUM legal name stripped of parenthetical aliases/acronyms
    (e.g. ``(LG)``, ``(SAFE)``, ``(ECM)``, ``(KING-PUCK-...)``) and trailing
    French corporate legal forms (``SAS``, ``SA``, ``SARL``, ``SCA``,
    ``SOC COOP AGRICOLE``, etc.). Otherwise cleans ``signal.catalog_site_name``
    by stripping trailing `` - <site>`` and `` (<site>)`` plant suffixes plus
    trailing corporate legal forms.

    Args:
        signal: Enriched ``OutboundSignal`` to derive a LinkedIn HQ query term from.

    Returns:
        Sanitized company name suitable for quoted LinkedIn People Search.
    """
    if not signal.operator_mismatch and signal.dinum_legal_name and signal.dinum_legal_name.strip():
        base = _sanitize_search_fragment(signal.dinum_legal_name, max_length=160)
        without_parens = _WHITESPACE_RE.sub(" ", _PARENTHETICAL_RE.sub(" ", base)).strip()
        candidate = without_parens if _has_meaningful_remainder(without_parens) else base
        cleaned = _strip_trailing_legal_forms(candidate)
        if _has_meaningful_remainder(cleaned):
            return _sanitize_search_fragment(cleaned, max_length=100)

    site_base = _sanitize_search_fragment(signal.catalog_site_name, max_length=160)
    current = site_base
    while True:
        updated = current
        no_paren = _TRAILING_PARENTHETICAL_RE.sub("", updated).strip()
        if _has_meaningful_remainder(no_paren):
            updated = no_paren
        no_dash = _TRAILING_DASH_SITE_RE.sub("", updated).strip()
        if _has_meaningful_remainder(no_dash):
            updated = no_dash
        if updated == current:
            break
        current = updated

    cleaned = _strip_trailing_legal_forms(current)
    if _has_meaningful_remainder(cleaned):
        return _sanitize_search_fragment(cleaned, max_length=100)
    return _sanitize_search_fragment(site_base, max_length=100)


def build_linkedin_people_search_url(
    company_name: str | None,
    angle: OutboundAngle,
    *,
    target_role: str | None = None,
    account_archetype: AccountArchetype | None = None,
) -> str:
    """Build a deterministic, zero-scraping LinkedIn People Search URL.

    Uses strict ``urllib.parse.quote`` encoding with tailored French decision-maker
    role keywords per outbound angle (or curated account archetype/role). When
    ``company_name`` is ``None`` or empty for Angle B/C signals, emits a clean
    segment-level France query rather than embedding any industrial plant name.

    Args:
        company_name: Target company name to quote in search, or ``None``/empty
            for a segment-level France query.
        angle: Primary outbound angle driving default role/segment selection.
        target_role: Optional explicit role title from a curated ``OutboundAccount``.
        account_archetype: Optional curated account archetype for Angle B/C targeting.

    Returns:
        Safe ``https://www.linkedin.com/search/results/people/?keywords=...`` URL.
    """
    clean_company = _sanitize_search_fragment(company_name, max_length=100) if company_name else ""
    clean_role = _sanitize_search_fragment(target_role, max_length=100) if target_role else ""

    if not clean_company and not clean_role and account_archetype is None:
        segment_query = _ANGLE_SEGMENT_LINKEDIN_QUERIES.get(angle)
        if segment_query is not None:
            encoded = quote(segment_query, safe="")
            return f"{LINKEDIN_PEOPLE_SEARCH_BASE}?keywords={encoded}&origin=GLOBAL_SEARCH_HEADER"

    if clean_role:
        role_clause = f'"{clean_role}"' if " " in clean_role else clean_role
    elif account_archetype is not None:
        role_clause = _ARCHETYPE_LINKEDIN_ROLE_QUERIES[account_archetype]
    else:
        role_clause = _ANGLE_LINKEDIN_ROLE_QUERIES[angle]

    if clean_company:
        keywords = f'{role_clause} "{clean_company}" France'
    else:
        keywords = f"{role_clause} France"

    encoded = quote(keywords, safe="")
    return f"{LINKEDIN_PEOPLE_SEARCH_BASE}?keywords={encoded}&origin=GLOBAL_SEARCH_HEADER"


def resolve_linkedin_search_url(
    signal: OutboundSignal,
    matched_account: OutboundAccount | None = None,
) -> str:
    """Resolve the safest LinkedIn profile or People Search URL for a lead.

    Priority order:
    1. When ``matched_account`` has an explicit validated ``contact_linkedin_url``,
       return it directly.
    2. When ``matched_account`` is present without a direct profile URL, search
       ``matched_account.company_name`` with its ``target_role`` and ``archetype``.
    3. For Angle B/C signals without a ``matched_account``, emit a clean
       segment-level France query (never quoting the industrial plant name).
    4. For Angle A (and ``WATCHLIST_OTHER``), search the cleaned HQ company name
       returned by ``clean_company_name_for_search(signal)``.

    Args:
        signal: Enriched ICPE enforcement signal.
        matched_account: Optional paired curated target account.

    Returns:
        Validated ``https://`` LinkedIn URL.
    """
    if matched_account is not None:
        if matched_account.contact_linkedin_url is not None:
            return matched_account.contact_linkedin_url
        return build_linkedin_people_search_url(
            matched_account.company_name,
            signal.angle,
            target_role=matched_account.target_role,
            account_archetype=matched_account.archetype,
        )
    if signal.angle in SEGMENT_ONLY_ANGLES:
        return build_linkedin_people_search_url(None, signal.angle)
    return build_linkedin_people_search_url(
        clean_company_name_for_search(signal),
        signal.angle,
    )


__all__ = [
    "CLOUDFLARE_DOH_URL",
    "DEFAULT_HTTP_TIMEOUT_S",
    "DEFAULT_USER_AGENT",
    "DINUM_CACHE_TTL_DAYS",
    "DINUM_MIN_INTERVAL_S",
    "LINKEDIN_PEOPLE_SEARCH_BASE",
    "RECHERCHE_ENTREPRISES_URL",
    "SEGMENT_ONLY_ANGLES",
    "DinumCorporateProfile",
    "DinumEnricher",
    "MxAuditResult",
    "audit_domain_mx_gateway",
    "build_linkedin_people_search_url",
    "classify_mx_hosts",
    "clean_company_name_for_search",
    "extract_corporate_parent",
    "normalize_ascii_text",
    "normalize_domain_name",
    "recommended_channel_for_mx",
    "resolve_linkedin_search_url",
    "strip_incidental_pii",
]
