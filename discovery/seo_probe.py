"""Zero-dependency French Google Autocomplete (Suggest) keyword & question probe.

Collects real French B2B search suggestions and questions across VigilSite's
five target buyer archetypes (SSP consultancies, industrial insurers/brokers,
logistics REITs, EHS/ESG SaaS vendors, environmental/M&A law firms) to ground
SEO metadata, llms.txt, and post-validation programmatic SEO architecture.

Outputs are written strictly under gitignored ``data/01-vigilsite-icpe/``.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

logger = logging.getLogger(__name__)

SUGGEST_BASE_URL = "https://suggestqueries.google.com/complete/search"
ALLOWED_SUGGEST_HOSTS = frozenset({"suggestqueries.google.com"})
USER_AGENT = "daas-labs-vigilsite-seo-probe/0.1 (research)"
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_DELAY_SECONDS = 0.35
MAX_RESPONSE_BYTES = 1_048_576
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class SuggestProbeError(Exception):
    """Raised when an autocomplete query fails validation or upstream fetch."""


@dataclass(frozen=True)
class SeedSpec:
    """Definition of a single French search seed query.

    Attributes:
        query: Raw French seed string sent to Google Suggest.
        intent_bucket: Coarse strategic intent bucket of the seed.
    """

    query: str
    intent_bucket: str


@dataclass(frozen=True)
class SuggestionRecord:
    """Normalized, deduplicated search suggestion with intent and buyer tags.

    Attributes:
        suggestion: Exact suggestion string returned by Google Suggest.
        normalized: Lowercased ASCII-folded deduplication key.
        intent: Classified primary search intent.
        is_question: Whether the suggestion is phrased as a question.
        archetypes: Matched VigilSite buyer archetypes.
        matched_seeds: All seed queries that surfaced this suggestion.
    """

    suggestion: str
    normalized: str
    intent: str
    is_question: bool
    archetypes: tuple[str, ...]
    matched_seeds: tuple[str, ...]


class SuggestFetcher(Protocol):
    """Structural interface for fetching raw suggestion strings for one query."""

    def fetch(self, query: str) -> list[str]:
        """Return ordered autocomplete suggestions for ``query``."""
        ...


DEFAULT_SEEDS: tuple[SeedSpec, ...] = (
    # 1. Entity / SIRET / Portfolio lookup
    SeedSpec("recherche icpe", "lookup_siret"),
    SeedSpec("recherche icpe par siret", "lookup_siret"),
    SeedSpec("icpe siret", "lookup_siret"),
    SeedSpec("savoir si une entreprise est icpe", "lookup_siret"),
    SeedSpec("savoir si un site est icpe", "lookup_siret"),
    SeedSpec("liste installations classées", "lookup_siret"),
    SeedSpec("base icpe", "lookup_siret"),
    SeedSpec("georisques icpe", "lookup_siret"),
    SeedSpec("georisques installations classées", "lookup_siret"),
    SeedSpec("vérifier statut seveso", "lookup_siret"),
    SeedSpec("arrêté préfectoral icpe", "lookup_siret"),
    SeedSpec("consulter arrêté préfectoral icpe", "lookup_siret"),
    SeedSpec("trouver arrêté préfectoral icpe", "lookup_siret"),
    # 2. Compliance / Risk / APMD / Sanctions
    SeedSpec("mise en demeure icpe", "compliance_risk_apmd"),
    SeedSpec("arrêté de mise en demeure icpe", "compliance_risk_apmd"),
    SeedSpec("arrêté mise en demeure dreal", "compliance_risk_apmd"),
    SeedSpec("sanction icpe", "compliance_risk_apmd"),
    SeedSpec("suspension activité icpe", "compliance_risk_apmd"),
    SeedSpec("astreinte administrative icpe", "compliance_risk_apmd"),
    SeedSpec("inspection icpe", "compliance_risk_apmd"),
    SeedSpec("rapport inspection dreal", "compliance_risk_apmd"),
    SeedSpec("icpe 1510", "compliance_risk_apmd"),
    SeedSpec("icpe 1510 incendie", "compliance_risk_apmd"),
    SeedSpec("icpe 1510 entrepôt", "compliance_risk_apmd"),
    SeedSpec("icpe sites et sols pollués", "compliance_risk_apmd"),
    SeedSpec("icpe cessation d'activité", "compliance_risk_apmd"),
    SeedSpec("due diligence environnementale icpe", "compliance_risk_apmd"),
    SeedSpec("audit environnemental icpe", "compliance_risk_apmd"),
    SeedSpec("passif environnemental icpe", "compliance_risk_apmd"),
    SeedSpec("icpe assurance incendie", "compliance_risk_apmd"),
    SeedSpec("icpe pfas", "compliance_risk_apmd"),
    # 3. Technical / API / CSV / GIS / MCP
    SeedSpec("api georisques", "api_data_mcp"),
    SeedSpec("api icpe", "api_data_mcp"),
    SeedSpec("données icpe", "api_data_mcp"),
    SeedSpec("export icpe", "api_data_mcp"),
    SeedSpec("icpe qgis", "api_data_mcp"),
    SeedSpec("icpe csv", "api_data_mcp"),
    SeedSpec("georisques api", "api_data_mcp"),
    # 4. Monitoring / Tooling / Alerts
    SeedSpec("veille icpe", "monitoring_tooling"),
    SeedSpec("veille réglementaire icpe", "monitoring_tooling"),
    SeedSpec("alerte icpe", "monitoring_tooling"),
    SeedSpec("logiciel suivi icpe", "monitoring_tooling"),
    SeedSpec("suivi arrêté préfectoral", "monitoring_tooling"),
    # 5. Direct French buyer questions
    SeedSpec("comment savoir si une entreprise est classée icpe", "question_informational"),
    SeedSpec("comment trouver un arrêté préfectoral icpe", "question_informational"),
    SeedSpec("où trouver les arrêtés de mise en demeure icpe", "question_informational"),
    SeedSpec("comment vérifier si un terrain est pollué icpe", "question_informational"),
    SeedSpec("que faire en cas de mise en demeure icpe", "question_informational"),
    SeedSpec("quel délai mise en demeure icpe", "question_informational"),
)

_QUESTION_STARTERS: tuple[str, ...] = (
    "comment ",
    "ou trouver",
    "ou consulter",
    "que faire",
    "quel ",
    "quelle ",
    "quelles ",
    "quels ",
    "qui ",
    "quand ",
    "pourquoi ",
    "est ce ",
    "est-ce ",
    "peut on ",
    "peut-on ",
    "savoir si ",
    "combien ",
)


def normalize_text(value: str) -> str:
    """Return a lowercased, accent-stripped, single-spaced normalization key.

    Args:
        value: Arbitrary French text string.

    Returns:
        Normalized ASCII-folded string suitable for deduplication and matching.
    """
    collapsed = " ".join(value.strip().lower().split())
    decomposed = unicodedata.normalize("NFKD", collapsed)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def is_question_query(query: str) -> bool:
    """Return True when a French search query is phrased as a question.

    Args:
        query: Raw French search query.

    Returns:
        True if the query ends with ``?`` or begins with a French interrogative.
    """
    stripped = query.strip()
    if not stripped:
        return False
    if stripped.endswith("?"):
        return True
    folded = normalize_text(stripped)
    return any(folded.startswith(prefix) for prefix in _QUESTION_STARTERS)


def classify_intent(query: str, fallback_bucket: str) -> str:
    """Classify a collected suggestion into a primary VigilSite intent bucket.

    Args:
        query: Collected French suggestion string.
        fallback_bucket: Intent bucket of the originating seed.

    Returns:
        One of ``api_data_mcp``, ``monitoring_tooling``, ``lookup_siret``,
        ``compliance_risk_apmd``, or ``question_informational``.
    """
    folded = normalize_text(query)
    if any(
        token in folded
        for token in (
            "api",
            "csv",
            "json",
            "qgis",
            "sig",
            "geojson",
            "shapefile",
            "export",
            "excel",
            "webhook",
            "mcp",
            "scraping",
            "open data",
            "opendata",
            "base de donnees",
            "telecharger",
        )
    ):
        return "api_data_mcp"
    if any(
        token in folded
        for token in ("veille", "alerte", "logiciel", "outil", "suivi", "monitoring", "plateforme")
    ):
        return "monitoring_tooling"
    if any(
        token in folded
        for token in (
            "siret",
            "siren",
            "recherche",
            "savoir si",
            "liste",
            "carte",
            "annuaire",
            "consulter",
            "trouver",
            "verifier",
            "georisques",
        )
    ):
        return "lookup_siret"
    if any(
        token in folded
        for token in (
            "mise en demeure",
            "apmd",
            "sanction",
            "suspension",
            "astreinte",
            "amende",
            "inspection",
            "dreal",
            "1510",
            "seveso",
            "pollu",
            "cessation",
            "pfas",
            "incendie",
            "apsad",
            "audit",
            "due diligence",
            "passif",
            "non conformite",
        )
    ):
        return "compliance_risk_apmd"
    if is_question_query(query):
        return "question_informational"
    return fallback_bucket


def detect_archetypes(query: str) -> tuple[str, ...]:
    """Tag which VigilSite buyer archetypes match a French search query.

    Args:
        query: Collected French suggestion string.

    Returns:
        Sorted tuple of matching archetype slugs (empty if generic).
    """
    folded = normalize_text(query)
    matched: list[str] = []
    if any(
        token in folded
        for token in (
            "pollu",
            "ssp",
            "sol",
            "piezo",
            "cessation",
            "qgis",
            "terrain",
            "basias",
            "basol",
            "sis",
            "audit",
            "passif",
        )
    ):
        matched.append("ssp")
    if any(
        token in folded
        for token in ("incendie", "apsad", "assurance", "sinistre", "risque", "seveso", "1510")
    ):
        matched.append("insurers_brokers")
    if any(
        token in folded
        for token in ("1510", "entrepot", "logistique", "terrain", "foncier", "cessation", "passif")
    ):
        matched.append("reits_funds")
    if any(
        token in folded
        for token in ("api", "csv", "json", "webhook", "mcp", "logiciel", "veille", "siret", "base")
    ):
        matched.append("ehs_esg_saas")
    if any(
        token in folded
        for token in (
            "mise en demeure",
            "sanction",
            "suspension",
            "astreinte",
            "contester",
            "recours",
            "l.171",
            "due diligence",
            "arrete",
            "dreal",
        )
    ):
        matched.append("law_firms")
    return tuple(sorted(set(matched)))


def neutralize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula-injection prefixes in a CSV cell.

    Args:
        value: Raw string cell value.

    Returns:
        Cell value prefixed with ``'`` if it starts with a formula trigger.
    """
    if value.startswith(CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def build_suggest_url(query: str, language: str = "fr", country: str = "fr") -> str:
    """Build and validate a Google Suggest endpoint URL.

    Args:
        query: Search string to expand.
        language: Two-letter UI language code (default ``fr``).
        country: Two-letter country bias code (default ``fr``).

    Returns:
        Validated HTTPS URL pointing strictly to ``suggestqueries.google.com``.

    Raises:
        SuggestProbeError: If ``query`` is blank or the URL host fails validation.
    """
    cleaned = query.strip()
    if not cleaned:
        raise SuggestProbeError("Seed query must not be empty.")
    params = urllib.parse.urlencode(
        {
            "client": "firefox",
            "hl": language,
            "gl": country,
            "q": cleaned,
        }
    )
    url = f"{SUGGEST_BASE_URL}?{params}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_SUGGEST_HOSTS:
        raise SuggestProbeError(f"Disallowed autocomplete endpoint URL: {url}")
    return url


def parse_suggest_payload(raw_bytes: bytes) -> list[str]:
    """Parse a Google Suggest Firefox JSON payload into a list of strings.

    Expected upstream JSON shape: ``[query_str, [suggestion_1, suggestion_2, ...]]``.

    Args:
        raw_bytes: Raw UTF-8 or Latin-1 HTTP response body.

    Returns:
        Cleaned, non-empty list of suggestion strings.

    Raises:
        SuggestProbeError: If payload is malformed JSON or unexpected structure.
    """
    if not raw_bytes:
        return []
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1")

    try:
        parsed: object = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SuggestProbeError(f"Invalid JSON in autocomplete response: {exc}") from exc

    if not isinstance(parsed, list) or len(parsed) < 2 or not isinstance(parsed[1], list):
        raise SuggestProbeError("Unexpected Google Suggest response structure.")

    results: list[str] = []
    for item in parsed[1]:
        if isinstance(item, str):
            stripped = " ".join(item.strip().split())
            if stripped:
                results.append(stripped)
    return results


class GoogleSuggestFetcher:
    """HTTP client fetching live suggestions from Google Suggest FR.

    Attributes:
        timeout: Socket timeout per HTTP request in seconds.
        language: ISO language code (``fr``).
        country: ISO country code (``fr``).
    """

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        language: str = "fr",
        country: str = "fr",
    ) -> None:
        self.timeout = timeout
        self.language = language
        self.country = country

    def fetch(self, query: str) -> list[str]:
        """Fetch live autocomplete suggestions for a single query string.

        Args:
            query: French seed query.

        Returns:
            List of suggested search strings.

        Raises:
            SuggestProbeError: On HTTP error, timeout, or oversized response.
        """
        url = build_suggest_url(query, language=self.language, country=self.country)
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
                "Accept-Language": f"{self.language}-{self.country.upper()},{self.language};q=0.9",
                "Connection": "close",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SuggestProbeError(f"Autocomplete request failed for {query!r}: {exc}") from exc

        if len(body) > MAX_RESPONSE_BYTES:
            raise SuggestProbeError(f"Autocomplete response exceeded {MAX_RESPONSE_BYTES} bytes.")
        return parse_suggest_payload(body)


def run_probe(
    seeds: tuple[SeedSpec, ...],
    fetcher: SuggestFetcher,
    delay_seconds: float = DEFAULT_DELAY_SECONDS,
) -> tuple[list[SuggestionRecord], list[str]]:
    """Run autocomplete expansion across all seeds and deduplicate findings.

    Args:
        seeds: Ordered tuple of French seed specifications.
        fetcher: Implementation of ``SuggestFetcher`` (live HTTP or test double).
        delay_seconds: Polite pause between consecutive requests.

    Returns:
        A tuple ``(records, errors)`` containing deduplicated ``SuggestionRecord``
        objects sorted by seed frequency and alphabetical order, plus any
        non-fatal seed error messages.
    """
    seen_display: dict[str, str] = {}
    seen_seeds: dict[str, list[str]] = {}
    seen_fallback: dict[str, str] = {}
    errors: list[str] = []

    for index, seed in enumerate(seeds):
        if index > 0 and delay_seconds > 0:
            time.sleep(delay_seconds)
        try:
            suggestions = fetcher.fetch(seed.query)
        except SuggestProbeError as exc:
            logger.warning("Seed failed (%s): %s", seed.query, exc)
            errors.append(f"{seed.query}: {exc}")
            continue

        for raw_suggestion in suggestions:
            norm = normalize_text(raw_suggestion)
            if not norm:
                continue
            if norm not in seen_display:
                seen_display[norm] = raw_suggestion
                seen_seeds[norm] = [seed.query]
                seen_fallback[norm] = seed.intent_bucket
            elif seed.query not in seen_seeds[norm]:
                seen_seeds[norm].append(seed.query)

    records: list[SuggestionRecord] = []
    for norm, display in seen_display.items():
        records.append(
            SuggestionRecord(
                suggestion=display,
                normalized=norm,
                intent=classify_intent(display, seen_fallback[norm]),
                is_question=is_question_query(display),
                archetypes=detect_archetypes(display),
                matched_seeds=tuple(seen_seeds[norm]),
            )
        )

    records.sort(key=lambda rec: (-len(rec.matched_seeds), rec.intent, rec.normalized))
    return records, errors


def write_outputs(
    records: list[SuggestionRecord],
    errors: list[str],
    output_dir: Path,
    seed_count: int,
) -> tuple[Path, Path]:
    """Persist probe results as structured JSON and Excel-safe UTF-8 BOM CSV.

    Args:
        records: Deduplicated suggestion records.
        errors: Any non-fatal seed fetch error strings.
        output_dir: Destination directory (typically gitignored ``data/...``).
        seed_count: Total number of seed queries executed.

    Returns:
        Tuple of ``(json_path, csv_path)``.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "seo_suggestions.json"
    csv_path = output_dir / "seo_suggestions.csv"

    intent_counts: dict[str, int] = {}
    question_count = 0
    for rec in records:
        intent_counts[rec.intent] = intent_counts.get(rec.intent, 0) + 1
        if rec.is_question:
            question_count += 1

    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "seed_count": seed_count,
        "unique_suggestions": len(records),
        "question_count": question_count,
        "intent_breakdown": dict(sorted(intent_counts.items())),
        "error_count": len(errors),
        "errors": errors,
        "suggestions": [asdict(rec) for rec in records],
    }
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "suggestion",
                "intent",
                "is_question",
                "archetypes",
                "seed_hits",
                "matched_seeds",
            ]
        )
        for rec in records:
            writer.writerow(
                [
                    neutralize_csv_cell(rec.suggestion),
                    neutralize_csv_cell(rec.intent),
                    "yes" if rec.is_question else "no",
                    neutralize_csv_cell(", ".join(rec.archetypes)),
                    str(len(rec.matched_seeds)),
                    neutralize_csv_cell(" | ".join(rec.matched_seeds)),
                ]
            )

    return json_path, csv_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments for the SEO autocomplete probe."""
    parser = argparse.ArgumentParser(
        description="Collect French Google Autocomplete suggestions for VigilSite ICPE discovery."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/01-vigilsite-icpe"),
        help="Output directory for gitignored JSON/CSV results (default: data/01-vigilsite-icpe).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_DELAY_SECONDS,
        help="Delay in seconds between consecutive autocomplete requests (default: 0.35).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="HTTP request timeout in seconds (default: 10.0).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the VigilSite SEO autocomplete probe."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parse_args(argv)
    fetcher = GoogleSuggestFetcher(timeout=args.timeout)
    logger.info("Running French autocomplete probe across %d seeds...", len(DEFAULT_SEEDS))
    records, errors = run_probe(DEFAULT_SEEDS, fetcher=fetcher, delay_seconds=args.delay)
    json_path, csv_path = write_outputs(
        records=records,
        errors=errors,
        output_dir=args.output_dir,
        seed_count=len(DEFAULT_SEEDS),
    )
    logger.info(
        "Collected %d unique suggestions (%d errors). Wrote %s and %s.",
        len(records),
        len(errors),
        json_path,
        csv_path,
    )
    return 0 if records else 1


if __name__ == "__main__":
    raise SystemExit(main())
