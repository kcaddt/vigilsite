"""Unit and edge-case tests for the VigilSite French SEO autocomplete probe."""

from __future__ import annotations

import csv
import http.client
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import seo_probe as sp


class _FakeFetcher:
    """Deterministic in-memory SuggestFetcher for unit testing."""

    def __init__(self, responses: dict[str, list[str]], failing: set[str] | None = None) -> None:
        self._responses = responses
        self._failing = failing or set()

    def fetch(self, query: str) -> list[str]:
        if query in self._failing:
            raise sp.SuggestProbeError(f"Simulated timeout for {query}")
        return list(self._responses.get(query, []))


def test_build_suggest_url_enforces_host_and_fr_params() -> None:
    """Generated autocomplete URLs must target suggestqueries.google.com with FR locale."""
    url = sp.build_suggest_url("recherche icpe par siret")
    assert url.startswith("https://suggestqueries.google.com/complete/search?")
    assert "hl=fr" in url
    assert "gl=fr" in url
    assert "client=firefox" in url


def test_build_suggest_url_rejects_empty_seed() -> None:
    """Edge case: empty or whitespace-only queries raise SuggestProbeError."""
    with pytest.raises(sp.SuggestProbeError):
        sp.build_suggest_url("   ")


def test_parse_suggest_payload_valid_and_edge_cases() -> None:
    """Parser handles accented UTF-8, Latin-1 fallback, empty bytes, and malformed JSON."""
    valid = json.dumps(["icpe", ["arrêté préfectoral icpe", "  mise   en demeure  ", ""]]).encode(
        "utf-8"
    )
    assert sp.parse_suggest_payload(valid) == ["arrêté préfectoral icpe", "mise en demeure"]

    latin1_payload = b'["icpe", ["arr\xeat\xe9 icpe"]]'
    assert sp.parse_suggest_payload(latin1_payload) == ["arrêté icpe"]

    assert sp.parse_suggest_payload(b"") == []

    with pytest.raises(sp.SuggestProbeError):
        sp.parse_suggest_payload(b"{not-json")

    with pytest.raises(sp.SuggestProbeError):
        sp.parse_suggest_payload(b'{"unexpected": true}')


def test_classification_questions_and_archetypes() -> None:
    """Intent classifier, question detector, and buyer archetype tagging work on French queries."""
    assert sp.is_question_query("Comment savoir si une entreprise est ICPE")
    assert sp.is_question_query("Où trouver les arrêtés de mise en demeure ?")
    assert not sp.is_question_query("api georisques")
    assert not sp.is_question_query("")

    assert sp.classify_intent("api georisques icpe json", "lookup_siret") == "api_data_mcp"
    assert sp.classify_intent("veille réglementaire icpe logiciel", "lookup_siret") == (
        "monitoring_tooling"
    )
    assert sp.classify_intent("recherche icpe par siret", "compliance_risk_apmd") == "lookup_siret"
    assert sp.classify_intent("mise en demeure icpe 1510 incendie", "lookup_siret") == (
        "compliance_risk_apmd"
    )

    archetypes = sp.detect_archetypes("mise en demeure icpe 1510 entrepôt incendie")
    assert "insurers_brokers" in archetypes
    assert "reits_funds" in archetypes
    assert "law_firms" in archetypes


def test_run_probe_deduplicates_across_seeds_and_isolates_errors() -> None:
    """run_probe deduplicates accent/case variants and continues past individual seed timeouts."""
    seeds = (
        sp.SeedSpec("icpe siret", "lookup_siret"),
        sp.SeedSpec("api icpe", "api_data_mcp"),
        sp.SeedSpec("timeout seed", "lookup_siret"),
    )
    fetcher = _FakeFetcher(
        responses={
            "icpe siret": ["Recherche ICPE par SIRET", "api georisques icpe"],
            "api icpe": ["API Géorisques ICPE", "export icpe csv qgis"],
        },
        failing={"timeout seed"},
    )
    records, errors = sp.run_probe(seeds, fetcher=fetcher, delay_seconds=0.0)
    assert len(errors) == 1
    assert "timeout seed" in errors[0]

    by_norm = {rec.normalized: rec for rec in records}
    assert len(by_norm) == 3
    api_rec = by_norm["api georisques icpe"]
    assert api_rec.intent == "api_data_mcp"
    assert api_rec.matched_seeds == ("icpe siret", "api icpe")


def test_write_outputs_neutralizes_csv_formula_injection(tmp_path: Path) -> None:
    """Edge case: CSV export neutralizes leading formula characters and uses UTF-8 BOM."""
    records = [
        sp.SuggestionRecord(
            suggestion='=HYPERLINK("http://evil","click")',
            normalized="=hyperlink",
            intent="lookup_siret",
            is_question=False,
            archetypes=("ssp",),
            matched_seeds=("+seed",),
        )
    ]
    json_path, csv_path = sp.write_outputs(
        records=records,
        errors=[],
        output_dir=tmp_path,
        seed_count=1,
    )
    assert json_path.is_file()
    assert csv_path.is_file()
    raw_csv = csv_path.read_bytes()
    assert raw_csv.startswith(b"\xef\xbb\xbf")

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[1][0].startswith("'=HYPERLINK")
    assert rows[1][5].startswith("'+seed")


@pytest.mark.parametrize(
    ("query", "fallback", "expected"),
    [
        # Word-boundary collision regressions (sig/api/export/liste/veille/audit/1510)
        ("consignation administrative icpe", "lookup_siret", "compliance_risk_apmd"),
        ("consignation icpe", "lookup_siret", "compliance_risk_apmd"),
        ("icpe papier carton 2430", "lookup_siret", "lookup_siret"),
        ("icpe papier carton", "lookup_siret", "lookup_siret"),
        ("exportation dechets icpe", "lookup_siret", "lookup_siret"),
        ("export icpe csv", "lookup_siret", "api_data_mcp"),
        ("spécialiste icpe", "compliance_risk_apmd", "compliance_risk_apmd"),
        ("site surveillé icpe", "lookup_siret", "lookup_siret"),
        ("audition icpe", "lookup_siret", "lookup_siret"),
        ("icpe 15100", "lookup_siret", "lookup_siret"),
        ("icpe 1510", "lookup_siret", "compliance_risk_apmd"),
        # Live misclassifications & hyphen normalization
        ("rapport de base icpe", "lookup_siret", "compliance_risk_apmd"),
        ("base icpe dreal", "lookup_siret", "lookup_siret"),
        ("base aria icpe", "lookup_siret", "compliance_risk_apmd"),
        ("géorisques données icpe", "lookup_siret", "api_data_mcp"),
        ("non-conformité icpe", "lookup_siret", "compliance_risk_apmd"),
        ("redevance pfas icpe", "lookup_siret", "compliance_risk_apmd"),
        (
            "liste des installations classées soumises à garanties financières",
            "lookup_siret",
            "compliance_risk_apmd",
        ),
        # Precedence: enforcement vs soft download/lookup
        ("télécharger arrêté mise en demeure icpe", "lookup_siret", "compliance_risk_apmd"),
        ("trouver mise en demeure icpe", "lookup_siret", "compliance_risk_apmd"),
        ("consulter rapport inspection dreal", "lookup_siret", "compliance_risk_apmd"),
        # Precedence: explicit interrogatives vs transactional "savoir si"
        (
            "comment savoir si mon entreprise est classée icpe",
            "lookup_siret",
            "question_informational",
        ),
        (
            "où trouver les arrêtés de mise en demeure icpe",
            "lookup_siret",
            "question_informational",
        ),
        (
            "que faire en cas de mise en demeure icpe",
            "compliance_risk_apmd",
            "question_informational",
        ),
        ("quel délai mise en demeure icpe", "compliance_risk_apmd", "question_informational"),
        ("savoir si une entreprise est icpe", "lookup_siret", "lookup_siret"),
        ("savoir si un site est icpe", "lookup_siret", "lookup_siret"),
        # MCP disambiguation: EU Directive 2015/2193 vs Model Context Protocol
        ("mcp icpe", "api_data_mcp", "compliance_risk_apmd"),
        ("serveur mcp icpe", "lookup_siret", "api_data_mcp"),
        ("georisques mcp", "lookup_siret", "api_data_mcp"),
        ("georisque api v2", "lookup_siret", "api_data_mcp"),
        ("notification icpe", "lookup_siret", "monitoring_tooling"),
    ],
)
def test_classify_intent_regressions_and_precedence(
    query: str, fallback: str, expected: str
) -> None:
    """Intent classifier avoids substring collisions and respects precedence."""
    assert sp.classify_intent(query, fallback) == expected


@pytest.mark.parametrize(
    ("query", "must_include", "must_exclude"),
    [
        # Word-boundary false positives: risque in georisque(s), api in papier, sol/sis/terrain/1510
        ("api georisques", ("ehs_esg_saas",), ("insurers_brokers",)),
        ("georisque api v2", ("ehs_esg_saas",), ("insurers_brokers",)),
        (
            "georisques icpe",
            (),
            ("ehs_esg_saas", "insurers_brokers", "law_firms", "reits_funds", "ssp"),
        ),
        ("rapport de base icpe", ("law_firms", "reits_funds", "ssp"), ("ehs_esg_saas",)),
        ("icpe papier carton 2430", (), ("ehs_esg_saas",)),
        ("icpe panneau solaire", (), ("ssp",)),
        ("solvant icpe", (), ("ssp",)),
        ("matière solide icpe", (), ("ssp",)),
        ("icpe risque sismique", ("insurers_brokers",), ("ssp",)),
        ("zone sismique icpe", (), ("ssp",)),
        ("assistance icpe", (), ("ssp",)),
        ("résistance au feu icpe", (), ("ssp",)),
        ("eau souterraine icpe", ("ssp",), ("reits_funds",)),
        ("icpe 15100", (), ("insurers_brokers", "reits_funds")),
        # Multi-archetype enforcement & domain mappings
        ("mise en demeure icpe", ("insurers_brokers", "law_firms", "reits_funds", "ssp"), ()),
        (
            "mise en demeure icpe seine maritime",
            ("insurers_brokers", "law_firms", "reits_funds", "ssp"),
            (),
        ),
        (
            "consignation administrative icpe",
            ("insurers_brokers", "law_firms", "reits_funds", "ssp"),
            ("ehs_esg_saas",),
        ),
        ("amende administrative icpe", ("insurers_brokers", "law_firms", "reits_funds", "ssp"), ()),
        ("icpe pfas", ("insurers_brokers", "law_firms", "ssp"), ()),
        ("redevance pfas icpe", ("ehs_esg_saas", "insurers_brokers", "law_firms", "ssp"), ()),
        ("icpe données sig", ("ehs_esg_saas", "reits_funds", "ssp"), ()),
        ("attes icpe", ("reits_funds", "ssp"), ()),
        ("icpe 2714", ("insurers_brokers", "ssp"), ()),
        ("icpe 2713", ("insurers_brokers", "ssp"), ()),
        ("icpe 2712", ("insurers_brokers", "ssp"), ()),
        ("icpe 2921", ("ehs_esg_saas", "insurers_brokers", "reits_funds"), ()),
        ("icpe bruit", ("law_firms", "ssp"), ()),
        ("d9a icpe", ("insurers_brokers", "reits_funds", "ssp"), ()),
        ("base icpe dreal", ("ehs_esg_saas",), ("law_firms",)),
        # MCP disambiguation & non-buyer noise suppression
        ("mcp icpe", (), ("ehs_esg_saas",)),
        ("serveur mcp icpe", ("ehs_esg_saas",), ()),
        ("inspecteur icpe dreal", (), ("law_firms",)),
        (
            "inspecteur icpe salaire",
            (),
            ("ehs_esg_saas", "insurers_brokers", "law_firms", "reits_funds", "ssp"),
        ),
        (
            "liste installations classées bruxelles",
            (),
            ("ehs_esg_saas", "insurers_brokers", "law_firms", "reits_funds", "ssp"),
        ),
    ],
)
def test_detect_archetypes_regressions(
    query: str, must_include: tuple[str, ...], must_exclude: tuple[str, ...]
) -> None:
    """Archetype tagging suppresses substring false positives and maps multi-buyer queries."""
    actual = set(sp.detect_archetypes(query))
    assert set(must_include).issubset(actual)
    assert actual.isdisjoint(set(must_exclude))


def test_normalize_text_and_noise_classification() -> None:
    """Normalization folds ligatures and punctuation separators; noise filter flags junk."""
    assert (
        sp.normalize_text("cessation d'activité — non-conformité œuvre 2714-1")
        == "cessation d activite — non conformite oeuvre 2714 1"
    )
    assert sp.classify_noise("inspecteur icpe salaire") == "careers"
    assert sp.classify_noise("inspecteur icpe dreal") == "careers_inspector_role"
    assert sp.classify_noise("liste installations classées wallonie") == "non_france"
    assert sp.classify_noise("https www georisques icpe") == "navigational_url_junk"
    assert sp.classify_noise("base de données icpe déclaration") == "regime_declaration"
    assert sp.classify_noise("comment savoir si mon entreprise est classée icpe") == (
        "single_site_sme"
    )
    assert sp.classify_noise("cessation d activité icpe en ligne") == "single_site_teleprocedure"
    assert sp.classify_noise("mise en demeure icpe") is None


def test_build_suggest_url_validates_locale_codes() -> None:
    """Locale codes must be strict two-letter ASCII strings to avoid header injection."""
    with pytest.raises(sp.SuggestProbeError):
        sp.build_suggest_url("icpe", language="fr\r\nX-Bad: 1")
    with pytest.raises(sp.SuggestProbeError):
        sp.build_suggest_url("icpe", country="france")


def test_fetcher_wraps_http_exception_and_oversized_response() -> None:
    """Fetcher converts http.client.HTTPException and oversized bodies into SuggestProbeError."""
    fetcher = sp.GoogleSuggestFetcher(timeout=2.0)

    with patch("urllib.request.urlopen", side_effect=http.client.IncompleteRead(b"partial")):
        with pytest.raises(sp.SuggestProbeError):
            fetcher.fetch("icpe siret")

    fake_response = MagicMock()
    fake_response.__enter__.return_value.read.return_value = b"x" * (sp.MAX_RESPONSE_BYTES + 1)
    with patch("urllib.request.urlopen", return_value=fake_response):
        with pytest.raises(sp.SuggestProbeError):
            fetcher.fetch("icpe siret")


def test_write_outputs_emits_all_intent_keys_including_zero(tmp_path: Path) -> None:
    """JSON intent_breakdown always emits all five canonical intent keys (including zeros)."""
    records = [
        sp.SuggestionRecord(
            suggestion="icpe siret",
            normalized="icpe siret",
            intent="lookup_siret",
            is_question=False,
            archetypes=("ehs_esg_saas",),
            matched_seeds=("icpe siret",),
        )
    ]
    json_path, _ = sp.write_outputs(records=records, errors=[], output_dir=tmp_path, seed_count=1)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["intent_breakdown"] == {
        "api_data_mcp": 0,
        "compliance_risk_apmd": 0,
        "lookup_siret": 1,
        "monitoring_tooling": 0,
        "question_informational": 0,
    }


def test_default_seeds_integrity_and_cli_validation() -> None:
    """DEFAULT_SEEDS stays at 49 unique entries with valid buckets; CLI rejects bad floats."""
    assert len(sp.DEFAULT_SEEDS) == 49
    normalized = [sp.normalize_text(seed.query) for seed in sp.DEFAULT_SEEDS]
    assert len(set(normalized)) == len(normalized)
    assert all(seed.intent_bucket in sp.ALL_INTENTS for seed in sp.DEFAULT_SEEDS)

    for bad_argv in (
        ["--timeout", "0"],
        ["--timeout", "-2"],
        ["--timeout", "nan"],
        ["--timeout", "inf"],
        ["--delay", "-1"],
        ["--delay", "nan"],
        ["--delay", "inf"],
    ):
        with pytest.raises(SystemExit):
            sp.parse_args(bad_argv)
