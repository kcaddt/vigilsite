"""Unit and edge-case tests for the VigilSite French SEO autocomplete probe."""

from __future__ import annotations

import csv
import json
from pathlib import Path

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
            suggestion="=HYPERLINK(\"http://evil\",\"click\")",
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
