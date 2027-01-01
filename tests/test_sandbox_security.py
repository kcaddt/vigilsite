"""Static security, CSP, and dataset integrity tests for VigilSite V0 Sandbox."""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path

import enrich_history as eh
import extract_sample as es

SANDBOX_DIR = Path("sample/sandbox")
INDEX_HTML = SANDBOX_DIR / "index.html"
STYLES_CSS = SANDBOX_DIR / "styles.css"
APP_JS = SANDBOX_DIR / "app.js"
DATA_JSON = SANDBOX_DIR / "data" / "sample_250.json"
FONTS_DIR = SANDBOX_DIR / "assets" / "fonts"
INTER_WOFF2 = FONTS_DIR / "InterVariable.woff2"
JETBRAINS_WOFF2 = FONTS_DIR / "JetBrainsMono-Variable.woff2"
JAKARTA_WOFF2 = FONTS_DIR / "PlusJakartaSans-Variable.woff2"
FAVICON_SVG = SANDBOX_DIR / "favicon.svg"
OG_IMAGE_PNG = SANDBOX_DIR / "assets" / "og-image.png"
ROBOTS_TXT = SANDBOX_DIR / "robots.txt"
SITEMAP_XML = SANDBOX_DIR / "sitemap.xml"
LLMS_TXT = SANDBOX_DIR / "llms.txt"
DESIGN_SYSTEM_MD = SANDBOX_DIR / "DESIGN_SYSTEM.md"
README_MD = SANDBOX_DIR / "README.md"
CONFIDENTIALITE_HTML = SANDBOX_DIR / "confidentialite.html"
SOURCES_HTML = SANDBOX_DIR / "sources.html"
MENTIONS_HTML = SANDBOX_DIR / "mentions-legales.html"
CONDITIONS_HTML = SANDBOX_DIR / "conditions.html"
TARIFS_HTML = SANDBOX_DIR / "fr" / "tarifs" / "index.html"
DIAGNOSTIC_HTML = SANDBOX_DIR / "fr" / "diagnostic-icpe" / "index.html"
TARIFS_JS = SANDBOX_DIR / "assets" / "tarifs.js"
MOCKUP_HTML = Path("design/storefront_mockup.html")
HEADERS_FILE = SANDBOX_DIR / "_headers"
NOT_FOUND_HTML = SANDBOX_DIR / "404.html"

_TOUR_WEBP_FILES = (
    "01-portefeuille.webp",
    "02-fiche-dreal.webp",
    "03-echeances.webp",
    "04-diagnostic-parc.webp",
)
_OLD_VERBOSE_MAP_CTA = "Ouvrir la fiche complète (historique & rubriques)"
_SHORT_MAP_CTA = "Fiche complète"

_FORBIDDEN_DOM_SINKS = (
    "innerHTML",
    "outerHTML",
    "document.write",
    "insertAdjacentHTML",
    "eval(",
    "new Function",
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CIVILITY_WORD_RE = re.compile(
    r"\b(?:Mr\.?|Mme\.?|Mlle\.?|Monsieur|Madame)\s+[A-ZÉÈÊËÀÂÄÔÖÙÛÜÇ]",
    flags=re.IGNORECASE,
)
_MONSIEUR_ABBR_RE = re.compile(r"\bM\.\s+[A-ZÉÈÊËÀÂÄÔÖÙÛÜÇ]")
_REDACTED_SOLE_PROPRIETOR_SITE_IDS = frozenset(
    {
        "0003301518",
        "0003303141",
        "0003704053",
        "0003900123",
        "0003902544",
        "0005501666",
    }
)
_REDACTED_SOLE_PROPRIETOR_NAME = "Exploitant individuel (masqué)"


def test_sandbox_files_exist() -> None:
    """All static storefront, pricing, legal assets, and the 250-APMD bundle must exist."""
    assert INDEX_HTML.is_file()
    assert STYLES_CSS.is_file()
    assert APP_JS.is_file()
    assert DATA_JSON.is_file()
    assert TARIFS_HTML.is_file()
    assert TARIFS_JS.is_file()
    assert MENTIONS_HTML.is_file()
    assert CONDITIONS_HTML.is_file()
    assert CONFIDENTIALITE_HTML.is_file()
    assert SOURCES_HTML.is_file()
    assert not (SANDBOX_DIR / "data" / "sample_50.json").exists()


def test_index_html_has_strict_csp_and_no_inline_handlers() -> None:
    """index.html enforces a strict CSP with zero unsafe-inline/unsafe-eval or third-party CDNs."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert 'http-equiv="Content-Security-Policy"' in html
    assert "default-src 'self'" in html
    assert "script-src 'self'" in html
    assert "style-src 'self'" in html
    assert "font-src 'self'" in html
    assert "basemaps.cartocdn.com" in html
    assert "unsafe-inline" not in html
    assert "unsafe-eval" not in html
    assert "fonts.googleapis.com" not in html
    # Strictly allow-list CARTO tiles, Web3Forms, Cloudflare Web Analytics, and Umami Cloud EU
    csp_match = re.search(
        r'http-equiv="Content-Security-Policy"\s+content="([^"]+)"',
        html,
        flags=re.DOTALL,
    )
    assert csp_match is not None
    csp_hosts = set(re.findall(r"https://([^/\s;'\"]+)", csp_match.group(1)))
    assert csp_hosts == {
        "a.basemaps.cartocdn.com",
        "b.basemaps.cartocdn.com",
        "c.basemaps.cartocdn.com",
        "d.basemaps.cartocdn.com",
        "api.web3forms.com",
        "static.cloudflareinsights.com",
        "cloudflareinsights.com",
        "cloud.umami.is",
        "gateway.umami.is",
        "api-gateway.umami.dev",
    }
    # Remote <script src> restricted strictly to Umami Cloud cookieless tracker; zero remote CSS
    remote_scripts = re.findall(r'<script[^>]+src="(https?://[^"]+)"', html, flags=re.IGNORECASE)
    assert remote_scripts == ["https://cloud.umami.is/script.js"]
    assert not re.search(
        r'<link[^>]+rel="stylesheet"[^>]+href="https?://', html, flags=re.IGNORECASE
    )
    assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert html.count("<h1") == 1
    assert "Licence Ouverte" in html
    assert "OpenStreetMap" in html


def test_app_js_avoids_unsafe_dom_sinks_and_validates_urls_and_csv() -> None:
    """app.js and assets/tarifs.js use safe DOM APIs, zero inline styles, and validate URLs/CSV."""
    js = APP_JS.read_text(encoding="utf-8")
    tarifs_js = TARIFS_JS.read_text(encoding="utf-8")
    for label, source in (("app.js", js), ("assets/tarifs.js", tarifs_js)):
        for sink in _FORBIDDEN_DOM_SINKS:
            assert sink not in source, f"Forbidden DOM/execution sink found in {label}: {sink}"
        assert ".style." not in source, f"Inline .style. mutation found in {label}"
        for forbidden_storage in ("document.cookie", "localStorage", "sessionStorage"):
            assert forbidden_storage not in source, (
                f"Forbidden persistent storage in {label}: {forbidden_storage}"
            )
    assert "georisques.gouv.fr" in js
    assert "lucien@vigilsite.com" in js
    assert "api.web3forms.com/submit" in js
    assert "noopener noreferrer" in js
    assert "sanitizeCsvCell" in js
    assert "api.web3forms.com/submit" in tarifs_js
    assert "be99c3fb-d6d0-4349-86a9-faa4eb5f2aa5" in tarifs_js
    for token in (
        "75 € HT",
        "900 € HT",
        "90 € HT",
        "150 € HT",
        "1 800 € HT",
        "325 € HT",
        "3 900 € HT",
        "+50 €",
        "+60 €",
        "pilot_60d",
        "9 000 € HT",
    ):
        assert token in tarifs_js, f"Missing Scenario R token {token!r} in assets/tarifs.js"
    assert "125 € HT" not in tarifs_js
    assert "1 500 € HT" not in tarifs_js


def test_sandbox_dataset_has_250_verified_enforcement_acts_with_zero_pii() -> None:
    """sample_250.json holds 250 schema-valid enriched SIRET records (<= 2.0 MB, 0 PII)."""
    raw_text = DATA_JSON.read_text(encoding="utf-8")
    assert DATA_JSON.stat().st_size <= 2_000_000
    assert _EMAIL_RE.findall(raw_text) == []
    assert _CIVILITY_WORD_RE.findall(raw_text) == []
    assert _MONSIEUR_ABBR_RE.findall(raw_text) == []

    bundle = json.loads(raw_text)
    records = bundle["records"]
    assert len(records) == 250

    seen_ids: set[str] = set()
    redacted_ei_seen: set[str] = set()
    departments: set[str] = set()
    sites_with_l2_ocr = 0
    for rec in records:
        assert es.validate_record(rec) == []
        assert eh.validate_enriched_record(rec) == []
        if rec["site_id"] in _REDACTED_SOLE_PROPRIETOR_SITE_IDS:
            assert rec["establishment_name"] == _REDACTED_SOLE_PROPRIETOR_NAME, (
                f"Unredacted sole proprietor name on site_id={rec['site_id']}"
            )
            redacted_ei_seen.add(rec["site_id"])
        assert rec["act_type"] in {"APMD_FORMAL_NOTICE", "SANCTION_FINE_OR_SUSPENSION"}
        assert isinstance(rec.get("ai_summary"), str) and len(rec["ai_summary"].strip()) >= 40
        assert isinstance(rec.get("ai_summary_generated_at"), str)
        assert len(rec.get("non_conformities") or []) >= 1
        assert rec["source_pdf_url"].startswith(
            ("https://www.georisques.gouv.fr/", "https://georisques.gouv.fr/")
        )
        assert isinstance(rec.get("site_stats"), dict)
        enforcement = rec.get("enforcement_status")
        assert isinstance(enforcement, dict)
        assert enforcement.get("code") in {"OPEN", "OVERDUE", "LIFTED", "SANCTIONED"}
        assert isinstance(rec.get("rubriques_detailed"), list)

        timeline = rec.get("timeline")
        assert isinstance(timeline, list)
        assert len(timeline) >= 1
        has_extracted_l2 = False
        for item in timeline:
            assert str(item.get("source_pdf_url") or "").startswith(
                ("https://www.georisques.gouv.fr/", "https://georisques.gouv.fr/")
            )
            if item.get("ocr_status") == "EXTRACTED":
                has_extracted_l2 = True
        if has_extracted_l2:
            sites_with_l2_ocr += 1

        key = f"{rec['site_id']}::{rec['source_pdf_url']}"
        assert key not in seen_ids
        seen_ids.add(key)
        loc = rec["location"]
        if loc.get("department"):
            departments.add(str(loc["department"]))
        assert isinstance(loc["latitude"], (int, float))
        assert isinstance(loc["longitude"], (int, float))
        assert 41.0 <= loc["latitude"] <= 51.5
        assert -5.5 <= loc["longitude"] <= 10.0

    assert redacted_ei_seen == _REDACTED_SOLE_PROPRIETOR_SITE_IDS
    assert len(departments) >= 50
    assert sites_with_l2_ocr >= 200
    serialized = json.dumps(records, ensure_ascii=False)
    assert _EMAIL_RE.findall(serialized) == []


def test_bundled_woff2_fonts_exist_with_valid_magic_bytes() -> None:
    """Self-hosted SIL OFL variable woff2 fonts are bundled locally for font-src 'self'."""
    for font_path in (INTER_WOFF2, JETBRAINS_WOFF2, JAKARTA_WOFF2):
        assert font_path.is_file(), f"Missing bundled font: {font_path}"
        header = font_path.read_bytes()[:4]
        assert header == b"wOF2", f"Invalid WOFF2 magic header for {font_path.name}: {header!r}"


def test_styles_css_matches_locked_design_system_and_blocks_remote_urls() -> None:
    """styles.css enforces Forest Green, crisp white canvas, zero pills/shadows, and local fonts."""
    css = STYLES_CSS.read_text(encoding="utf-8")
    assert not re.search(r"url\s*\(\s*['\"]?https?://", css, flags=re.IGNORECASE)
    assert "@import" not in css
    assert "999px" not in css
    assert "--shadow-card" not in css
    assert "--accent: #143d2b;" in css
    assert "--bg-canvas: #ffffff;" in css
    assert "--border-hairline: #e5e7eb;" in css
    assert "--pin-fire: #ff2e4c;" in css
    assert "--pin-water: #0070ff;" in css
    assert "--pin-waste: #00c853;" in css
    assert "--pin-admin: #ff9500;" in css
    assert ".cat-dot.is-fire" in css
    assert ".cat-dot.is-water" in css
    assert ".cat-dot.is-waste" in css
    assert ".cat-dot.is-admin" in css
    assert "overflow-x: clip;" in css
    assert ".hero-copy" in css
    assert "text-align: center;" in css
    assert "[hidden]" in css
    assert "@keyframes ocr-scan" in css
    assert "prefers-reduced-motion" in css
    assert "./assets/fonts/InterVariable.woff2" in css
    assert "./assets/fonts/JetBrainsMono-Variable.woff2" in css
    assert "./assets/fonts/PlusJakartaSans-Variable.woff2" in css


def test_index_html_and_app_js_implement_streamlined_architecture() -> None:
    """index.html and app.js enforce the upgraded PLG storefront, national stats, and CARTO map."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    normalized_html = " ".join(html.split())
    js = APP_JS.read_text(encoding="utf-8")
    assert "VIGILSITE" in html
    assert 'class="brand-mark"' in html
    assert "Veille réglementaire ICPE" in html
    assert "Portail de données Géorisques" not in html
    assert 'class="topbar-nav"' in html
    assert 'href="/fr/diagnostic-icpe/">Diagnostic<' in html
    assert ">Intégration<" in html
    assert "Intégrations et API" not in html
    assert 'href="https://app.vigilsite.com/connexion?source=nav_login"' not in html
    assert 'href="https://app.vigilsite.com/connexion?source=nav_cta"' in html
    assert ">Accéder à la plateforme<" in html
    assert 'href="https://app.vigilsite.com/connexion?source=home_hero"' in html
    assert 'class="diag-inline-home-card"' in html
    assert 'href="https://app.vigilsite.com/connexion?source=home_contact_shortcut"' in html
    assert 'id="mobile-nav-drawer"' in html
    assert "Accueil (/)" not in html
    assert "(/fr/tarifs/)" not in html
    assert "Tous droits réservés." in normalized_html
    assert 'id="footer-year"' in html
    assert 'href="/fr/tarifs/"' in html
    assert 'href="/mentions-legales"' in html
    assert 'href="/conditions"' in html
    assert 'href="/confidentialite"' in html
    assert 'href="/sources"' in html
    assert (
        '<h1 id="hero-heading">Une veille continue des arrêtés ICPE, indexés par SIRET</h1>' in html
    )
    assert (
        "Plus de 25 000 inspections ICPE sont réalisées chaque année en France." in normalized_html
    )
    assert "(25 920 en 2025)" not in normalized_html
    assert (
        "Gratuit jusqu'à 5 SIRET · Sans engagement · Email professionnel requis" in normalized_html
    )
    assert "Email pro requis" not in normalized_html
    assert "Explorer l'observatoire ↓" in normalized_html
    assert "Explorer les 50 exemples" not in html
    # Use-case prioritization: Assureurs and Foncières 1510 lead before SSP and Avocats/SaaS
    use_cases_start = html.index('id="use-cases"')
    use_cases_end = html.index("</section>", use_cases_start)
    use_cases_html = html[use_cases_start:use_cases_end]
    assureurs_pos = use_cases_html.index("Assureurs et courtiers")
    foncieres_pos = use_cases_html.index("Foncières logistiques 1510")
    ssp_pos = use_cases_html.index("Bureaux d'études SSP")
    assert assureurs_pos < foncieres_pos < ssp_pos
    assert "SIRET exploitant (distinct de la SCI propriétaire)" in normalized_html
    assert "Pré-qualifier instantanément le passif ICPE d'un site." in normalized_html
    assert (
        "Détecter les mises en demeure incendie (APSAD / 1510) dès leur publication."
        in normalized_html
    )
    assert "Intégrer les actes structurés dans votre flux de travail." in normalized_html
    # 4 Angles Morts (#capabilities) with concise rounded national census figures + OCR tooltip + H3
    assert 'id="capabilities"' in html
    assert 'id="ocr-tooltip-def"' in html
    assert 'role="tooltip"' in html
    for stat_token in (
        "56 886",
        "40 %",
        "23 000",
        "90 %",
        "3 544",
        "64 %",
        "68,8 %",
        "9 416",
        "4 500 €/j",
        "45 000 € d'amende",
        "5,3 %",
        "187 sur 3 544",
        "touchant 15 % des entrepôts 1510 et 23 % des sites Seveso",
        (
            "Obtenez gratuitement le bilan d'exposition de votre parc "
            "(sites ICPE, APMD, délais dépassés)."
        ),
    ):
        assert stat_token in normalized_html, f"Missing national census figure: {stat_token!r}"
    assert "15 % en 1510" not in normalized_html
    assert "45 000 € · 4 500 €/j" not in normalized_html
    # Pricing summary (#pricing-summary) with Scenario R and clickable OEM banner
    assert 'id="pricing-summary"' in html
    for price_token in (
        "75 € HT",
        "900 € HT / an",
        "150 € HT",
        "1 800 € HT / an",
        "325 € HT",
        "3 900 € HT / an",
        "9 000 € HT / an",
    ):
        assert price_token in normalized_html, f"Missing Scenario R summary price: {price_token!r}"
    assert "125 € HT" not in normalized_html
    assert "1 500 € HT" not in normalized_html
    assert 'class="pricing-oem-banner" href="/fr/tarifs/#oem"' in html
    assert (
        "Des arrêtés lisibles en un coup d'œil, exploitables dès leur publication"
        in normalized_html
    )
    assert "Synthèse automatique, alertes lundi, CSV et diagnostic gratuit." in normalized_html
    assert "diagnostic CSV agrégé gratuit" not in normalized_html
    assert "Grâce à VigilSite, centralisez vos établissements" in normalized_html
    assert "Fiche établissement" in normalized_html
    assert 'id="search-input"' not in html
    assert 'id="clear-search-btn"' not in html
    assert "buildAiSummaryCard" in js
    assert ".ai-summary-card" in STYLES_CSS.read_text(encoding="utf-8")
    assert "NUMÉRISATION D'ARRÊTÉS PRÉFECTORAUX" in html
    assert 'id="header-audit-cta"' not in html
    assert 'id="kpi-strip"' not in html
    assert 'id="methodologie"' not in html
    assert "Prototype bêta" not in html
    assert "contact@vigilsite.com" not in html
    assert "seul l'arrêté PDF officiel fait foi" in normalized_html
    assert 'id="hero-proof-frame"' in html
    assert 'id="use-cases"' in html
    assert 'id="sandbox"' in html
    assert 'id="tab-btn-map"' in html
    assert 'id="panel-map"' in html
    assert 'id="france-map-svg"' in html
    assert 'id="legend-fire-count"' in html
    assert 'id="legend-water-count"' in html
    assert 'id="legend-waste-count"' in html
    assert 'id="legend-admin-count"' in html
    assert 'id="map-zoom-in"' in html
    assert 'id="map-zoom-out"' in html
    assert 'id="map-reset-btn"' in html
    assert re.search(r'id="tab-btn-map"[^>]*aria-selected="true"', html, flags=re.DOTALL)
    assert re.search(r'id="panel-risk"[^>]*hidden', html, flags=re.DOTALL)
    assert 'id="audit-request-box"' in html
    assert "Tester sur votre cas d'usage" in html
    assert 'id="contact-first-name"' in html
    assert 'id="contact-last-name"' in html
    assert 'id="contact-company"' in html
    assert 'id="contact-email"' in html
    assert 'id="contact-profile"' in html
    assert 'id="contact-need"' in html
    assert "Demander à être contacté" in html
    assert "Demander à être contacté →" not in html
    assert "Fiche complète →" not in js
    assert "PDF officiel →" not in js
    assert "Tester sur ce SIRET →" not in js
    assert "renderHeroProof" in js
    assert "startHeroRotation" in js
    assert "classifyMapCategory" in js
    assert "hasMapCategory" in js
    assert "resolveMarkerCategory" in js
    assert "buildCategoryBadge" in js
    assert "getResponsiveDefaultZoom" in js
    assert "buildEnforcementStatusBadge" in js
    assert "renderSiteTimeline" in js
    assert "renderRubriquesTable" in js
    assert "sample_250.json" in js
    assert ">250 / 250 établissements<" in html
    assert ">250 établissements géolocalisés<" in html
    assert ">250 établissements filtrés<" in html
    assert "renderFranceMap" in js
    assert "basemaps.cartocdn.com" in js
    assert "CARTO_BASEMAPS_KEY" in js
    assert "createElementNS" in js


def test_seo_opengraph_jsonld_and_llm_discovery_assets() -> None:
    """Verify canonical, Open Graph, Twitter Card, valid JSON-LD, og-image PNG, and llms.txt."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert 'rel="canonical" href="https://vigilsite.com/"' in html
    assert 'hreflang="fr" href="https://vigilsite.com/"' in html
    assert 'rel="icon" type="image/svg+xml" href="./favicon.svg"' in html
    assert 'property="og:title"' in html
    assert 'property="og:description"' in html
    assert 'property="og:image" content="https://vigilsite.com/assets/og-image.png"' in html
    assert 'name="twitter:card" content="summary_large_image"' in html
    # Pre-rendered non-JS fallback content inside hero-proof-frame for LLM crawlers
    assert "31963279000733" in html
    assert "ARKEMA Lacq" in html

    # Valid Schema.org JSON-LD graph
    ld_match = re.search(
        r'<script type="application/ld\+json">(.*?)</script>',
        html,
        flags=re.DOTALL,
    )
    assert ld_match is not None, "Missing JSON-LD structured data block"
    ld_data = json.loads(ld_match.group(1))
    graph_types = {node.get("@type") for node in ld_data.get("@graph", [])}
    assert {"Organization", "SoftwareApplication", "Dataset"}.issubset(graph_types)

    # Favicon SVG + 1200x630 PNG social card
    assert FAVICON_SVG.is_file()
    assert "<svg" in FAVICON_SVG.read_text(encoding="utf-8")

    assert OG_IMAGE_PNG.is_file()
    png_bytes = OG_IMAGE_PNG.read_bytes()
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", png_bytes[16:24])
    assert (width, height) == (1200, 630)

    # robots.txt, sitemap.xml, and llms.txt
    assert ROBOTS_TXT.is_file()
    robots_text = ROBOTS_TXT.read_text(encoding="utf-8")
    assert "Sitemap: https://vigilsite.com/sitemap.xml" in robots_text

    assert SITEMAP_XML.is_file()
    sitemap_text = SITEMAP_XML.read_text(encoding="utf-8")
    assert "<loc>https://vigilsite.com/</loc>" in sitemap_text

    assert LLMS_TXT.is_file()
    llms_text = LLMS_TXT.read_text(encoding="utf-8")
    assert "VIGILSITE" in llms_text
    assert "https://vigilsite.com/" in llms_text
    assert "sample_250.json" in llms_text
    assert "Etalab" in llms_text

    # Cloudflare Workers Static Assets deployment config
    wrangler_path = Path("wrangler.jsonc")
    assert wrangler_path.is_file()
    wrangler_cfg = json.loads(wrangler_path.read_text(encoding="utf-8"))
    assert wrangler_cfg["name"] == "vigilsite"
    assert Path(wrangler_cfg["assets"]["directory"]) == SANDBOX_DIR

    assets_ignore = (SANDBOX_DIR / ".assetsignore").read_text(encoding="utf-8")
    assert "DESIGN_SYSTEM.md" in assets_ignore
    assert "README.md" in assets_ignore


def _extract_media_blocks(css: str, media_query: str) -> list[tuple[int, str]]:
    """Return all (start_offset, block_text) matches for a CSS @media query via brace parsing."""
    header = f"@media {media_query}"
    blocks: list[tuple[int, str]] = []
    search_from = 0
    while True:
        start = css.find(header, search_from)
        if start == -1:
            break
        brace_open = css.find("{", start)
        assert brace_open != -1, f"Malformed CSS block: {header}"
        depth = 0
        end = -1
        for idx in range(brace_open, len(css)):
            ch = css[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = idx + 1
                    break
        assert end != -1, f"Unclosed CSS block: {header}"
        blocks.append((start, css[start:end]))
        search_from = end
    return blocks


def _extract_rule_body(css_fragment: str, selector: str) -> str:
    """Return the declaration block for an exact CSS selector inside a CSS fragment."""
    pattern = re.compile(rf"{re.escape(selector)}\s*\{{([^}}]*)\}}", flags=re.DOTALL)
    match = pattern.search(css_fragment)
    assert match is not None, f"Missing CSS rule for selector: {selector}"
    return match.group(1)


def test_siret_overview_band_contract_and_static_fallback() -> None:
    """Band 2.5 (#siret-overview) locks the 4 real WebP shots and Play overlay."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    normalized_html = " ".join(html.split())
    css = STYLES_CSS.read_text(encoding="utf-8")
    js = APP_JS.read_text(encoding="utf-8")

    # Strict band order: use-cases < capabilities < sandbox < siret-overview < pricing < contact
    positions = [
        html.index('id="use-cases"'),
        html.index('id="capabilities"'),
        html.index('id="sandbox"'),
        html.index('id="siret-overview"'),
        html.index('id="pricing-summary"'),
        html.index('id="audit-request-box"'),
    ]
    assert positions == sorted(positions)
    assert 'class="page-home"' in html
    assert "body.page-home .cta-box" in css
    assert "#cfdcd4" not in css
    assert "background: var(--bg-canvas);" in _extract_rule_body(
        css, ".pricing-summary-card.is-free"
    )
    assert "background: var(--bg-subtle);" in _extract_rule_body(css, ".tour-step-tab")
    assert "background: var(--bg-subtle);" in _extract_rule_body(css, ".sandbox-band")
    assert "background: var(--bg-canvas);" in _extract_rule_body(css, ".tour-band")
    # Deduplicated tour footer CTA directly above pricing summary
    tour_footer_start = html.index('class="tour-footer-actions"')
    tour_footer_end = html.index("</div>", tour_footer_start)
    tour_footer_html = html[tour_footer_start:tour_footer_end]
    assert "Diagnostic gratuit →" in tour_footer_html
    assert "Voir les tarifs" not in tour_footer_html
    # Topbar nav follows reading order (without Intégration, moved to footer) across ALL pages
    expected_nav_labels = ["Observatoire", "Aperçu", "Diagnostic", "Tarifs"]
    expected_footer_links = [
        ("/fr/icpe/", "Observatoire"),
        ("/fr/diagnostic-icpe/", "Diagnostic gratuit"),
        ("/fr/tarifs/", "Tarifs"),
        ("/fr/etudes/barometre-apmd-icpe-2026/", "Étude 2026"),
        ("/fr/guides/mise-en-demeure-icpe-l171-8/", "Guide L.171-8"),
        ("/fr/solutions/saas-ehs-esg/", "SaaS EHS"),
        ("/fr/api/", "Intégration"),
        ("/fr/mcp/", "MCP"),
        ("/mentions-legales", "Mentions légales"),
        ("/conditions", "Conditions"),
        ("/confidentialite", "Confidentialité"),
        ("/sources", "Sources et licence"),
    ]
    nav_pages_checked = 0
    footer_pages_checked = 0
    for page_path in sorted(SANDBOX_DIR.rglob("*.html")):
        page_html = page_path.read_text(encoding="utf-8")
        nav_match = re.search(
            r'<nav class="topbar-nav"[^>]*>(.*?)</nav>',
            page_html,
            flags=re.DOTALL,
        )
        if nav_match is not None:
            labels = [
                lbl.strip() for lbl in re.findall(r">([^<]+)<", nav_match.group(1)) if lbl.strip()
            ]
            assert labels == expected_nav_labels, (
                f"Inconsistent topbar-nav order/items in {page_path}: {labels}"
            )
            nav_pages_checked += 1
        footer_match = re.search(
            r'<nav[^>]*class="footer-directory"[^>]*>(.*?)</nav>',
            page_html,
            flags=re.DOTALL,
        )
        assert footer_match is not None, f"Missing unified .footer-directory in {page_path}"
        footer_links = [
            (href, " ".join(lbl.split()))
            for href, lbl in re.findall(
                r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                footer_match.group(1),
                flags=re.DOTALL,
            )
        ]
        assert footer_links == expected_footer_links, (
            f"Inconsistent footer links in {page_path}: {footer_links}"
        )
        footer_pages_checked += 1
    assert nav_pages_checked >= 130
    assert footer_pages_checked >= 131

    # Guided 4-step real-screenshot demo IDs, white Play overlay, haloed cursor, and portal URLs
    for elem_id in (
        "siret-overview",
        "siret-overview-heading",
        "tour-play-toggle",
        "tour-step-tablist",
        "tour-stage",
        "tour-panel-portfolio",
        "tour-panel-dossier",
        "tour-panel-deadlines",
        "tour-panel-diagnostic",
        "tour-start-overlay",
        "tour-start-btn",
        "tour-explore-btn",
        "tour-demo-cursor",
        "tour-caption-overlay",
        "tour-caption-kicker",
        "tour-caption-text",
        "tour-prev-btn",
        "tour-next-btn",
        "tour-url-bar",
    ):
        assert f'id="{elem_id}"' in html, f"Missing Band 2.5 tour DOM id: #{elem_id}"
    assert "backdrop-blur" not in html
    assert "app.vigilsite.com/dossier/0003802000" in js
    assert "app.vigilsite.com/sites/" not in js
    assert "app.vigilsite.com/portefeuille" not in js
    # Mobile regression guards: caption lives outside clipped .tour-stage and no hover-freeze
    assert "tourPausedByHover" not in js
    stage_start = html.index('id="tour-stage"')
    start_overlay_end = html.index('id="tour-start-overlay"', stage_start)
    caption_pos = html.index('id="tour-caption-overlay"')
    assert caption_pos > start_overlay_end, (
        "#tour-caption-overlay must sit outside #tour-stage so mobile dock is never clipped"
    )
    assert "position: relative;" in _extract_rule_body(css, ".tour-window")

    # Authentic real-portal WebP screenshots exist on disk and pass RIFF/WEBP lossless validation
    tour_dir = SANDBOX_DIR / "assets" / "tour"
    for filename in _TOUR_WEBP_FILES:
        webp_path = tour_dir / filename
        assert webp_path.is_file(), f"Missing tour screenshot: {webp_path}"
        header = webp_path.read_bytes()[:16]
        assert header[:4] == b"RIFF" and header[8:12] == b"WEBP", (
            f"Invalid WebP magic header in {webp_path}"
        )
        assert header[12:16] == b"VP8L", (
            f"Tour UI screenshot must use lossless VP8L RGB (no blurry yuv420p): {webp_path}"
        )
        assert f"./assets/tour/{filename}" in html

    assert "01 · Portefeuille" in normalized_html
    assert "02 · Fiche établissement" in normalized_html
    assert "03 · Échéances" in normalized_html
    assert "04 · Diagnostic parc" in normalized_html
    assert "Diagnostic gratuit →" in normalized_html
    assert "Diagnostic CSV gratuit" not in normalized_html
    assert "&amp;" not in html, "Prefer plain French 'et' instead of ampersands in index.html"

    for fn_name in (
        "TOUR_STEPS",
        "TOUR_STEP_META",
        "dismissTourOverlay",
        "selectTourStep",
        "initPortalTour",
        "initMobileDrawer",
    ):
        assert fn_name in js, f"Missing JS tour/drawer symbol: {fn_name}"

    for selector in (
        ".tour-band",
        ".tour-step-tabs",
        ".tour-step-tab",
        ".tour-window",
        ".tour-stage",
        ".tour-screenshot",
        ".tour-start-overlay",
        ".tour-demo-cursor",
        ".tour-caption-overlay",
        ".tour-ov-btn",
        ".vs-tooltip-term",
        ".vs-tooltip-bubble",
        ".capabilities-grid",
        ".pricing-summary-grid",
        ".pricing-oem-banner",
        ".mobile-drawer",
    ):
        assert selector in css, f"Missing CSS selector in styles.css: {selector}"
    assert "scroll-margin-top: 72px;" in css


def test_shortened_map_cta_replaces_old_verbose_label_everywhere() -> None:
    """Shortened 'Fiche complète' CTA is active and the old verbose CTA is completely removed."""
    js = APP_JS.read_text(encoding="utf-8")
    assert f'"{_SHORT_MAP_CTA}"' in js

    for path in (INDEX_HTML, APP_JS, DESIGN_SYSTEM_MD, README_MD, LLMS_TXT):
        text = path.read_text(encoding="utf-8")
        assert _OLD_VERBOSE_MAP_CTA not in text, f"Leftover old verbose CTA in {path}"

    for doc_path in (DESIGN_SYSTEM_MD, README_MD, LLMS_TXT):
        assert _SHORT_MAP_CTA in doc_path.read_text(encoding="utf-8"), (
            f"Missing shortened CTA reference in {doc_path}"
        )


def test_siret_overview_responsive_and_reduced_motion_css() -> None:
    """Responsive breakpoints (1023px, 767px) and reduced-motion cascade order are locked."""
    css = STYLES_CSS.read_text(encoding="utf-8")

    # Base desktop: full-width header, centered borderless switcher with green active underline
    assert "max-width: none;" in _extract_rule_body(css, ".overview-header")
    switcher_base = _extract_rule_body(css, ".overview-switcher")
    assert "justify-content: center;" in switcher_base
    assert "border: none;" in switcher_base
    assert "border-bottom-color: var(--accent);" in _extract_rule_body(
        css, ".overview-switch-btn.is-active"
    )
    # Triptych visual band and inner white specimen alignment lock
    assert "flex: 1;" not in _extract_rule_body(css, ".overview-visual")
    assert "flex: 1;" in _extract_rule_body(css, ".overview-specimen")
    assert "flex: 1;" in _extract_rule_body(css, ".overview-card-caption")
    assert "grid-template-rows: subgrid;" in css

    # Tablet <= 1023px: 3-card triptych collapses cleanly to 1 column
    tablet_blocks = _extract_media_blocks(css, "(max-width: 1023px)")
    assert tablet_blocks, "Missing @media (max-width: 1023px) block"
    tablet_css = "\n".join(block for _, block in tablet_blocks)
    assert "grid-template-columns: 1fr;" in _extract_rule_body(tablet_css, ".overview-triptych")

    # Mobile <= 767px: centered header and centered borderless switcher
    mobile_blocks = _extract_media_blocks(css, "(max-width: 767px)")
    assert mobile_blocks, "Missing @media (max-width: 767px) block"
    mobile_css = "\n".join(block for _, block in mobile_blocks)
    assert "text-align: center;" in _extract_rule_body(mobile_css, ".overview-header")
    assert "justify-content: center;" in _extract_rule_body(mobile_css, ".overview-switcher")

    # Reduced motion: @media (prefers-reduced-motion: reduce) must appear AFTER base transitions
    base_transition_match = re.search(
        r"\.overview-specimen\s*\{[^}]*transition:\s*opacity[^}]*\}",
        css,
        flags=re.DOTALL,
    )
    assert base_transition_match is not None, "Missing base .overview-specimen transition rule"
    base_transition_end = base_transition_match.end()
    reduced_blocks = _extract_media_blocks(css, "(prefers-reduced-motion: reduce)")
    assert any(
        start > base_transition_end
        and ".overview-specimen" in block
        and ".overview-specimen.is-fading" in block
        and "transition: none;" in block
        for start, block in reduced_blocks
    ), (
        "@media (prefers-reduced-motion: reduce) must disable .overview-specimen transition "
        "AFTER the base rule in CSS cascade order"
    )


def test_legal_subpages_enforce_strict_csp_and_zero_personal_identity() -> None:
    """Legal pages enforce strict CSP, zero ampersands, zero PII, and LCEN/RGPD/CGU scope."""
    for page_path in (MENTIONS_HTML, CONDITIONS_HTML, CONFIDENTIALITE_HTML, SOURCES_HTML):
        assert page_path.is_file(), f"Missing static page: {page_path}"
        html = page_path.read_text(encoding="utf-8")
        assert 'http-equiv="Content-Security-Policy"' in html
        assert "default-src 'self'" in html
        assert "unsafe-inline" not in html
        assert "unsafe-eval" not in html
        assert "frame-ancestors" not in html
        assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
        assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE)
        assert html.count("<h1") == 1
        assert "&amp;" not in html
        assert "Tous droits réservés." in html
        assert "Licence Ouverte Etalab v2.0" in html
        assert _EMAIL_RE.findall(html) == []
        assert "varacca" not in html.lower()
        assert "./#audit-request-box" in html
        for footer_href in (
            "/fr/tarifs/",
            "/mentions-legales",
            "/conditions",
            "/confidentialite",
            "/sources",
        ):
            assert f'href="{footer_href}"' in html, (
                f"Missing footer link {footer_href!r} in {page_path}"
            )

    mentions = MENTIONS_HTML.read_text(encoding="utf-8")
    for token in (
        "LCEN",
        "Cloudflare Workers Static Assets",
        "europe-west1",
        "eur3",
        "Web3Forms",
        "Umami Software, Inc.",
        "https://www.etalab.gouv.fr/licence-ouverte-open-licence/",
    ):
        assert token in mentions, f"Missing required LCEN token {token!r} in mentions-legales.html"
    assert "[À compléter" not in mentions

    conditions = CONDITIONS_HTML.read_text(encoding="utf-8")
    for token in (
        "vigilsite.com",
        "app.vigilsite.com",
        "5 SIRET",
        "2 espaces gratuits",
        "2 remplacements",
        "Licence OEM",
        "SUPPRIMER",
        "L.171-8 II",
    ):
        assert token in conditions, f"Missing required CGU token {token!r} in conditions.html"

    privacy = CONFIDENTIALITE_HTML.read_text(encoding="utf-8")
    for token in (
        "vigilsite.com",
        "app.vigilsite.com",
        "eur3",
        "europe-west1",
        "Resend",
        "Web3Forms",
        "__Host-session",
        "__Host-csrf",
        "2020-091",
        "SUPPRIMER",
        "24 mois",
        "30 jours",
    ):
        assert token in privacy, f"Missing required RGPD token {token!r} in confidentialite.html"


def test_tarifs_page_enforces_strict_csp_scenario_r_pricing_and_faq_parity() -> None:
    """/fr/tarifs/ enforces strict CSP, Scenario R pricing, Web3Forms form, and FAQPage parity."""
    html = TARIFS_HTML.read_text(encoding="utf-8")
    normalized = " ".join(html.split())
    assert 'http-equiv="Content-Security-Policy"' in html
    assert "default-src 'self'" in html
    assert "unsafe-inline" not in html
    assert "unsafe-eval" not in html
    assert "frame-ancestors" not in html
    assert "gstatic.com" not in html.lower()
    remote_scripts = re.findall(r'<script[^>]+src="(https?://[^"]+)"', html, flags=re.IGNORECASE)
    assert remote_scripts == ["https://cloud.umami.is/script.js"]
    assert not re.search(
        r'<link[^>]+rel="stylesheet"[^>]+href="https?://', html, flags=re.IGNORECASE
    )
    assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE)
    assert not re.search(r"&(?!(?:lt|gt|quot);)", html)
    assert html.count("<h1") == 1
    assert _EMAIL_RE.findall(html) == []
    assert "varacca" not in html.lower()
    assert "parquet" not in html.lower()
    assert "siret valide" not in html.lower()
    assert not re.search(r"\b[LR]\.\s+\d", html)
    assert '<link rel="canonical" href="https://vigilsite.com/fr/tarifs/" />' in html
    assert '<meta name="robots" content="index, follow, max-image-preview:large" />' in html
    assert '<script type="module" src="/assets/tarifs.js"></script>' in html

    csp_match = re.search(
        r'http-equiv="Content-Security-Policy"\s+content="([^"]+)"',
        html,
        flags=re.DOTALL,
    )
    assert csp_match is not None
    csp_hosts = set(re.findall(r"https://([^/\s;'\"]+)", csp_match.group(1)))
    assert csp_hosts == {
        "api.web3forms.com",
        "static.cloudflareinsights.com",
        "cloudflareinsights.com",
        "cloud.umami.is",
        "gateway.umami.is",
        "api-gateway.umami.dev",
    }

    for token in (
        "75 € HT",
        "900 € HT / an",
        "180 € économisés",
        "3,00 € / SIRET / mois",
        "150 € HT",
        "1 800 € HT / an",
        "360 € économisés",
        "1,50 € / SIRET / mois",
        "325 € HT",
        "3 900 € HT / an",
        "780 € économisés",
        "0,65 € / SIRET / mois",
        "9 000 € HT / an",
        "CSV / JSON",
        "pilot_60d",
        'id="pricing-quote-form"',
        'id="pricing-botcheck"',
        'id="oem"',
    ):
        assert token in normalized, f"Missing Scenario R element {token!r} in fr/tarifs/index.html"
    assert "125 € HT" not in normalized
    assert "1 500 € HT" not in normalized
    assert not re.search(r"(?<!\d\s)\b500\s*€", normalized)

    # Valid JSON-LD FAQPage with strict visible summary parity (7 items)
    ld_match = re.search(
        r'<script type="application/ld\+json">(.*?)</script>',
        html,
        flags=re.DOTALL,
    )
    assert ld_match is not None
    ld_data = json.loads(ld_match.group(1))
    faq_nodes = [node for node in ld_data["@graph"] if node.get("@type") == "FAQPage"]
    assert len(faq_nodes) == 1
    ld_questions = [item["name"] for item in faq_nodes[0]["mainEntity"]]
    visible_summaries = re.findall(
        r'<details class="faq-item">\s*<summary class="faq-summary">(.*?)</summary>',
        html,
        flags=re.DOTALL,
    )
    assert len(ld_questions) == 7
    assert visible_summaries == ld_questions


def test_diagnostic_icpe_page_enforces_strict_csp_deeplink_and_faq_parity() -> None:
    """/fr/diagnostic-icpe/ enforces strict CSP, Layout B animation, ?next=diagnostic, and FAQ."""
    assert DIAGNOSTIC_HTML.is_file(), f"Missing static page: {DIAGNOSTIC_HTML}"
    diag_js = SANDBOX_DIR / "assets" / "diagnostic.js"
    assert diag_js.is_file(), f"Missing external CSP-strict animation script: {diag_js}"
    js_src = diag_js.read_text(encoding="utf-8")
    assert "innerHTML" not in js_src
    assert "eval(" not in js_src
    assert ".style." not in js_src

    html = DIAGNOSTIC_HTML.read_text(encoding="utf-8")
    normalized = " ".join(html.split())

    assert 'http-equiv="Content-Security-Policy"' in html
    assert "default-src 'self'" in html
    assert "unsafe-inline" not in html
    assert "unsafe-eval" not in html
    assert "frame-ancestors" not in html
    assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE)
    assert not re.search(r"&(?!(?:lt|gt|quot);)", html)
    assert html.count("<h1") == 1
    assert _EMAIL_RE.findall(html) == []
    assert "varacca" not in html.lower()
    assert '<link rel="canonical" href="https://vigilsite.com/fr/diagnostic-icpe/" />' in html
    assert 'href="https://app.vigilsite.com/connexion?next=diagnostic"' in html
    assert '<script src="/assets/diagnostic.js" defer></script>' in html
    assert 'class="diag-tool-hero"' in html
    assert 'class="diag-intro-context"' in html
    assert "Évaluez l'exposition ICPE de votre portefeuille" in normalized
    assert "Un bilan en moins d'une minute" in normalized
    assert '<span class="diag-step-pill-num">2</span> Analyse</button>' in re.sub(
        r"\s+", " ", html
    ).replace(" </button>", "</button>")
    assert "Analyse 56 886 sites" not in normalized
    assert "Étape 1 · Diagnostic gratuit</div>" in html
    assert "Étape 1 · Diagnostic gratuit (0 €)" not in normalized
    assert "Étape 2 · Espace VigilSite</div>" in html
    assert "Étape 2 · Espace VigilSite (dès 0 €" not in normalized
    assert "En mémoire vive" not in normalized
    assert "en mémoire vive" not in normalized
    assert "Siège ou établissement" in normalized
    assert "Vue d'ensemble immédiate" in normalized
    assert "0 octet stocké" not in normalized
    assert "Capture réelle" not in normalized
    assert "affichés dès 10 sites" not in normalized
    assert "5 diagnostics / 24 h" not in normalized
    assert "500 SIRET" not in normalized
    assert "p. N" not in normalized
    assert "Email professionnel requis" in normalized
    assert "Email pro requis" not in normalized

    # FAQPage JSON-LD parity with visible <summary> elements (3 items)
    ld_match = re.search(
        r'<script type="application/ld\+json">(.*?)</script>',
        html,
        flags=re.DOTALL,
    )
    assert ld_match is not None
    ld_data = json.loads(ld_match.group(1))
    faq_nodes = [node for node in ld_data["@graph"] if node.get("@type") == "FAQPage"]
    assert len(faq_nodes) == 1
    ld_questions = [item["name"] for item in faq_nodes[0]["mainEntity"]]
    visible_summaries = re.findall(
        r'<details class="faq-item"[^>]*>\s*<summary class="faq-summary">(.*?)</summary>',
        html,
        flags=re.DOTALL,
    )
    assert len(ld_questions) == 3
    assert visible_summaries == ld_questions


def test_zero_stale_stats_forbidden_cdns_or_parquet_across_storefront_and_mockup() -> None:
    """Storefront, legal pages, and design mockup contain zero stale N=250 stats or Parquet."""
    static_files = (
        INDEX_HTML,
        TARIFS_HTML,
        TARIFS_JS,
        APP_JS,
        MENTIONS_HTML,
        CONDITIONS_HTML,
        CONFIDENTIALITE_HTML,
        SOURCES_HTML,
    )
    for path in static_files:
        text = path.read_text(encoding="utf-8")
        lower = text.lower()
        assert "gstatic.com" not in lower, f"Forbidden gstatic CDN in {path}"
        assert "parquet" not in lower, f"Unsupported Parquet mention in {path}"
        assert not re.search(r"\b24(?:,0)?\s*%", text), f"Stale 24% suspension stat in {path}"
        assert "6,8 %" not in text and "21/308" not in text, (
            f"Stale ToUnicode inspection OCR claim in {path}"
        )

    mockup = MOCKUP_HTML.read_text(encoding="utf-8")
    assert "5,3 %" in mockup
    assert "90,8 %" in mockup
    assert "64,3 %" in mockup
    assert "68,8 %" in mockup
    assert "75 € HT" in mockup
    assert "900 € HT / an" in mockup
    assert "90 € HT/mois" in mockup
    assert not re.search(r"\b24(?:,0)?\s*%", mockup)
    assert "90,4 %" not in mockup
    assert "61,2 %" not in mockup
    assert "6,8 %" not in mockup
    assert "125 € HT" not in mockup
    assert "1 500 € HT" not in mockup

    # Zero VigilSite product-version v0/v1 phrasing anywhere across served storefront assets
    product_version_leak_re = re.compile(
        r"(?:sans\s+OCR(?:\s+des\s+inspections)?\s+en\s+v1|\ben\s+v[01]\b|"
        r"p[ée]rim[èe]tre(?:\s+d'extraction)?\s+v[01]\b|\bscope\s+v[01]\b|"
        r"no\s+inspection\s+OCR\s+in\s+v1|\bVigilSite\s+v[01]\b)",
        flags=re.IGNORECASE,
    )
    served_paths = list(SANDBOX_DIR.rglob("*.html")) + [
        SANDBOX_DIR / "llms.txt",
        SANDBOX_DIR / "schemas" / "mcp-tools.json",
        SANDBOX_DIR / "data" / "barometre_icpe_2026_agregat.json",
        SANDBOX_DIR / "data" / "datagouv" / "barometre_icpe_2026_indicateurs_globaux.csv",
        APP_JS,
        STYLES_CSS,
    ]
    for asset_path in served_paths:
        text = asset_path.read_text(encoding="utf-8")
        assert product_version_leak_re.search(text) is None, (
            f"VigilSite v0/v1 product-version wording leaked in {asset_path}"
        )


def _parse_headers_blocks(text: str) -> dict[str, list[str]]:
    """Parse Cloudflare Workers Static Assets _headers file into route -> header lines."""
    blocks: dict[str, list[str]] = {}
    current_route: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            current_route = raw_line.strip()
            blocks.setdefault(current_route, [])
        else:
            assert current_route is not None, f"Indented header without route: {raw_line!r}"
            blocks[current_route].append(raw_line.strip())
    return blocks


def test_wrangler_config_enforces_clean_routing_and_404_page() -> None:
    """wrangler.jsonc locks trailing-slash canonicalization and custom 404 page handling."""
    wrangler_cfg = json.loads(Path("wrangler.jsonc").read_text(encoding="utf-8"))
    assets = wrangler_cfg["assets"]
    assert assets["html_handling"] == "auto-trailing-slash"
    assert assets["not_found_handling"] == "404-page"


def test_cloudflare_headers_enforce_global_security_route_csp_and_cache() -> None:
    """_headers sets global security + default strict CSP, root override, and font caching."""
    assert HEADERS_FILE.is_file(), f"Missing Cloudflare headers file: {HEADERS_FILE}"
    blocks = _parse_headers_blocks(HEADERS_FILE.read_text(encoding="utf-8"))

    global_headers = blocks.get("/*", [])
    for required_header in (
        "X-Frame-Options: DENY",
        "X-Content-Type-Options: nosniff",
        "Referrer-Policy: strict-origin-when-cross-origin",
        "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ):
        assert required_header in global_headers, f"Missing global header: {required_header}"

    # Cloudflare Workers Static Assets evaluates exact paths (/) before wildcard (/*),
    # so emitting a second CSP on / would intersect with /* and break CARTO/Web3Forms.
    # Enforce HTTP-only frame-ancestors 'none' globally via /* while each HTML page's
    # <meta http-equiv="Content-Security-Policy"> enforces its exact route-specific policy.
    global_csp_lines = [h for h in global_headers if h.startswith("Content-Security-Policy:")]
    assert global_csp_lines == ["Content-Security-Policy: frame-ancestors 'none'"]

    for route in (
        "/",
        "/index.html",
        "/fr/*",
        "/fr/tarifs/*",
        "/mentions-legales",
        "/mentions-legales.html",
        "/conditions",
        "/conditions.html",
        "/confidentialite",
        "/confidentialite.html",
        "/sources",
        "/sources.html",
        "/404.html",
    ):
        route_headers = blocks.get(route, [])
        assert not any(h.startswith("Content-Security-Policy:") for h in route_headers), (
            f"Route {route} must not duplicate Content-Security-Policy over /*"
        )
        assert "Cache-Control: public, max-age=3600, must-revalidate" in route_headers

    font_headers = blocks.get("/assets/fonts/*", [])
    assert "! Cache-Control" in font_headers
    assert "Cache-Control: public, max-age=31536000, immutable" in font_headers
    assert "Cache-Control: public, max-age=86400" in blocks.get("/assets/*", [])
    assert "Cache-Control: public, max-age=86400" in blocks.get("/schemas/*", [])
    assert "Cache-Control: public, max-age=3600, must-revalidate" in blocks.get("/data/*", [])


def test_robots_txt_explicitly_allows_search_and_ai_crawlers() -> None:
    """robots.txt explicitly allows all major search and AI retrieval crawlers."""
    robots_text = ROBOTS_TXT.read_text(encoding="utf-8")
    for bot in (
        "*",
        "Bingbot",
        "OAI-SearchBot",
        "GPTBot",
        "PerplexityBot",
        "ClaudeBot",
        "Claude-SearchBot",
        "Google-Extended",
        "Applebot-Extended",
    ):
        assert re.search(
            rf"^User-agent:\s*{re.escape(bot)}\s*\nAllow:\s*/\s*$",
            robots_text,
            flags=re.MULTILINE,
        ), f"Missing explicit Allow: / rule for {bot} in robots.txt"
    assert "Sitemap: https://vigilsite.com/sitemap.xml" in robots_text


def test_404_page_enforces_strict_csp_noindex_and_recovery_links() -> None:
    """404.html enforces strict-CSP, Umami-only script, noindex/follow, zero PII, recovery."""
    assert NOT_FOUND_HTML.is_file(), f"Missing custom 404 page: {NOT_FOUND_HTML}"
    html = NOT_FOUND_HTML.read_text(encoding="utf-8")
    script_tags = re.findall(r"<script\b[^>]*>", html, flags=re.IGNORECASE)
    assert len(script_tags) == 1
    assert 'src="https://cloud.umami.is/script.js"' in script_tags[0]
    assert 'http-equiv="Content-Security-Policy"' in html
    assert "default-src 'self'" in html
    assert "frame-ancestors" not in html
    assert "unsafe-inline" not in html
    assert "unsafe-eval" not in html
    assert "cartocdn" not in html
    assert "web3forms" not in html
    assert 'name="robots" content="noindex, follow"' in html
    assert 'href="/styles.css"' in html
    assert 'href="/favicon.svg"' in html
    assert html.count("<h1") == 1
    assert "&amp;" not in html
    assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE)
    assert _EMAIL_RE.findall(html) == []
    assert "varacca" not in html.lower()
    for recovery_href in (
        "/",
        "/fr/icpe/",
        "/fr/etudes/barometre-apmd-icpe-2026/",
        "/fr/api/",
        "/#audit-request-box",
    ):
        assert f'href="{recovery_href}"' in html, f"Missing 404 recovery link: {recovery_href}"

    # frame-ancestors is enforced via HTTP _headers + X-Frame-Options, never in <meta> CSP
    for page_path in (INDEX_HTML, NOT_FOUND_HTML, CONFIDENTIALITE_HTML, SOURCES_HTML):
        page_html = page_path.read_text(encoding="utf-8")
        assert "frame-ancestors" not in page_html, (
            f"Ignored <meta> frame-ancestors directive found in {page_path}"
        )


def test_index_seo_links_jsonld_website_and_cookieless_attribution() -> None:
    """index.html links Wave 1 verticals/directory and app.js runs cookieless attribution."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "<title>VIGILSITE · Veille ICPE et mises en demeure par SIRET</title>" in html

    ld_match = re.search(
        r'<script type="application/ld\+json">(.*?)</script>',
        html,
        flags=re.DOTALL,
    )
    assert ld_match is not None
    ld_data = json.loads(ld_match.group(1))
    nodes_by_type = {node.get("@type"): node for node in ld_data.get("@graph", [])}
    assert "WebSite" in nodes_by_type
    assert nodes_by_type["WebSite"].get("inLanguage") == "fr-FR"
    assert nodes_by_type["WebSite"].get("publisher") == {
        "@id": "https://vigilsite.com/#organization"
    }
    assert nodes_by_type["Organization"].get("logo") == "https://vigilsite.com/favicon.svg"

    for solution_href in (
        "/fr/solutions/bureaux-etudes-ssp/",
        "/fr/solutions/assureurs-courtiers/",
        "/fr/solutions/foncieres-logistique/",
        "/fr/solutions/avocats-environnement/",
        "/fr/solutions/saas-ehs-esg/",
    ):
        assert f'<a class="usecase-link" href="{solution_href}">' in html
    assert "Voir la solution" not in html
    assert "Cas d'usage SSP →" in html
    assert "Cas d'usage assurance →" in html
    assert "Cas d'usage foncières →" in html
    assert "Avocats →" in html
    assert "SaaS EHS →" in html
    css = STYLES_CSS.read_text(encoding="utf-8")
    assert "font-family: var(--font-sans);" in _extract_rule_body(css, ".usecase-link")

    assert 'class="footer-directory"' in html
    for directory_href in (
        "/fr/icpe/",
        "/fr/etudes/barometre-apmd-icpe-2026/",
        "/fr/guides/mise-en-demeure-icpe-l171-8/",
        "/fr/solutions/saas-ehs-esg/",
        "/fr/api/",
        "/fr/mcp/",
    ):
        assert f'href="{directory_href}"' in html

    js = APP_JS.read_text(encoding="utf-8")
    for required_js_symbol in (
        "readUrlContext",
        "FROM_SLUG_PRESETS",
        "resolveFromPreset",
        "FRENCH_DEPT_CODE_RE",
        "normalizeText(loc.department) === q",
        'normalized.includes("fire")',
        'normalized.includes("admin")',
        '"lookup_icpe_by_siret"',
        "solutions-ssp",
        "solutions-assureurs",
        "solutions-foncieres",
        "solutions-avocats",
        "solutions-saas",
        "barometre",
        "observatoire",
        "obs-",
        "guide-l171-8",
        "guide-1510",
        "guide-api-ocr",
        "guide-due-diligence",
        "source_page",
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "referrer_host",
    ):
        assert required_js_symbol in js, (
            f"Missing cookieless attribution hook: {required_js_symbol}"
        )

    assert "vigilsite_get_icpe_risk" not in js, "Stale MCP preview tool name left in app.js"

    for forbidden_storage in ("document.cookie", "localStorage", "sessionStorage"):
        assert forbidden_storage not in js, (
            f"Forbidden persistent storage in app.js: {forbidden_storage}"
        )


def test_datagouv_open_data_exports_and_sources_enforce_privacy_and_attribution() -> None:
    """All 5 data.gouv.fr tidy CSVs, combined exports, and sources.html pass privacy gates."""
    datagouv_dir = SANDBOX_DIR / "data" / "datagouv"
    expected_csvs = (
        "barometre_icpe_2026_indicateurs_globaux.csv",
        "barometre_icpe_2026_categories_nc.csv",
        "barometre_icpe_2026_delais_nc.csv",
        "barometre_icpe_2026_rubriques_echantillon.csv",
        "barometre_icpe_2026_departements_echantillon.csv",
    )
    assert datagouv_dir.is_dir(), f"Missing data.gouv.fr tidy CSV dir: {datagouv_dir}"

    bundle = json.loads(DATA_JSON.read_text(encoding="utf-8"))
    forbidden_sirets = [str(r["siret"]) for r in bundle["records"] if r.get("siret")]
    forbidden_names = [
        str(r["establishment_name"]).strip().lower()
        for r in bundle["records"]
        if r.get("establishment_name")
    ]

    csv_paths = [datagouv_dir / name for name in expected_csvs]
    legacy_csv = SANDBOX_DIR / "data" / "barometre_icpe_2026_agregat.csv"
    legacy_json = SANDBOX_DIR / "data" / "barometre_icpe_2026_agregat.json"
    for path in csv_paths + [legacy_csv]:
        assert path.is_file(), f"Missing exported CSV: {path}"
        raw = path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"Forbidden UTF-8 BOM in {path}"
        assert b"\r" not in raw, f"Forbidden CRLF line endings in {path}"

    for path in csv_paths + [legacy_csv, legacy_json]:
        assert path.is_file(), f"Missing exported file: {path}"
        text = path.read_text(encoding="utf-8")
        text_lower = text.lower()
        assert _EMAIL_RE.findall(text) == [], f"Email leak in {path}"
        assert "varacca" not in text_lower, f"Personal name leak in {path}"
        for siret in forbidden_sirets:
            assert siret not in text, f"SIRET leak {siret} in {path}"
        for name in forbidden_names:
            assert name not in text_lower, f"Establishment name leak {name!r} in {path}"

    legacy_header = legacy_csv.read_text(encoding="utf-8").splitlines()[0]
    assert "sites_share_pct" not in legacy_header
    assert "share_pct" in legacy_header
    assert "share_denominator" in legacy_header

    sources_html = SOURCES_HTML.read_text(encoding="utf-8")
    assert "Chaque fiche établissement" in sources_html
    assert "Chaque fiche SIRET" not in sources_html
    assert "BRGM" in sources_html
    assert "INSEE" in sources_html
    assert "https://www.data.gouv.fr/dataservices/api-georisques" in sources_html
    assert "https://www.data.gouv.fr/dataservices/api-recherche-dentreprises" in sources_html
    assert "https://www.georisques.gouv.fr/" in sources_html
    assert "<code>SIRET</code>" not in sources_html
    assert "<code>georisques.gouv.fr</code>" not in sources_html
    assert "&amp;" not in sources_html


def test_homepage_seo_snippet_isolation_and_programmatic_discovery() -> None:
    """Homepage isolates sandbox records from snippets and surfaces API/MCP and brand identity."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    js = APP_JS.read_text(encoding="utf-8")
    llms_text = LLMS_TXT.read_text(encoding="utf-8")

    # 1. Dynamic 250-site sandbox shell is isolated from search snippets via data-nosnippet,
    #    while Hero and Band 3 intro remain fully snippetable.
    assert '<div class="sandbox-shell" data-nosnippet>' in html
    hero_end = html.index("</section>", html.index('class="hero-band"'))
    assert "data-nosnippet" not in html[:hero_end]
    band_intro_start = html.index('<div class="band-intro">')
    sandbox_shell_start = html.index('<div class="sandbox-shell" data-nosnippet>')
    band_intro_html = html[band_intro_start:sandbox_shell_start]
    assert "data-nosnippet" not in band_intro_html

    # 2. Visible clickable links to /fr/api/ and /fr/mcp/ inside Band 3 intro (not hidden/footer).
    assert '<a class="legal-inline-link" href="/fr/api/">API REST</a>' in band_intro_html
    assert '<a class="legal-inline-link" href="/fr/mcp/">MCP</a>' in band_intro_html

    # 3. Meta description leads with VigilSite, stays <= 160 chars, covers API/Webhooks/MCP,
    #    and never claims unsupported Parquet exports.
    meta_match = re.search(
        r'<meta\s+name="description"\s+content="([^"]+)"\s*/>',
        html,
        flags=re.DOTALL,
    )
    assert meta_match is not None, "Missing <meta name='description'> in index.html"
    meta_desc = " ".join(meta_match.group(1).split())
    assert meta_desc.startswith("VigilSite ")
    assert len(meta_desc) <= 160, f"Meta description too long ({len(meta_desc)} chars): {meta_desc}"
    for required_token in ("SIRET", "ICPE", "Géorisques", "CSV", "API REST", "Webhooks", "MCP"):
        assert required_token in meta_desc, f"Missing {required_token!r} in meta description"
    assert "parquet" not in html.lower()

    og_match = re.search(
        r'<meta\s+property="og:description"\s+content="([^"]+)"\s*/>',
        html,
        flags=re.DOTALL,
    )
    tw_match = re.search(
        r'<meta\s+name="twitter:description"\s+content="([^"]+)"\s*/>',
        html,
        flags=re.DOTALL,
    )
    assert og_match is not None and "MCP" in og_match.group(1)
    assert tw_match is not None and "MCP" in tw_match.group(1)

    # 4. Brand entity disambiguation (alternateName + verified LinkedIn sameAs) in JSON-LD.
    ld_match = re.search(
        r'<script type="application/ld\+json">(.*?)</script>',
        html,
        flags=re.DOTALL,
    )
    assert ld_match is not None
    ld_data = json.loads(ld_match.group(1))
    nodes_by_type = {node.get("@type"): node for node in ld_data.get("@graph", [])}
    org = nodes_by_type["Organization"]
    website = nodes_by_type["WebSite"]
    assert org.get("alternateName") == ["VigilSite", "vigilsite.com"]
    assert website.get("alternateName") == ["VigilSite", "vigilsite.com"]
    assert "https://www.linkedin.com/company/vigilsite" in (org.get("sameAs") or [])
    assert "https://www.data.gouv.fr/organizations/vigilsite" in (org.get("sameAs") or [])
    for token in ("API REST", "Webhooks", "MCP"):
        assert token in str(org.get("description") or "")

    # 5. llms.txt surfaces REST API, OpenAPI 3.1, Webhooks, and MCP in its opening 10 lines.
    opening_llms = "\n".join(llms_text.splitlines()[:10])
    for token in ("API", "OpenAPI 3.1", "Webhook", "MCP"):
        assert token in opening_llms, f"Missing {token!r} in llms.txt opening block"
    assert "parquet" not in llms_text.lower()

    # 6. app.js lazy-renders only the active sandbox view to avoid dumping 250 hidden records
    #    into the initial DOM crawled by search engines.
    assert "function renderResultCount()" in js
    assert "function renderActiveView()" in js
    render_all_start = js.index("function renderAllViews()")
    switch_view_start = js.index("function switchView(", render_all_start)
    render_all_body = js[render_all_start:switch_view_start]
    assert "renderResultCount();" in render_all_body
    assert "renderActiveView();" in render_all_body
    for eager_fn in (
        "renderSiteList();",
        "renderSiteDetail();",
        "renderPortfolioTable();",
        "renderDevPanel();",
    ):
        assert eager_fn not in render_all_body, (
            f"renderAllViews() must not eagerly render hidden tab via {eager_fn}"
        )
    switch_view_end = js.index("function downloadFilteredCsv(", switch_view_start)
    switch_view_body = js[switch_view_start:switch_view_end]
    assert "renderActiveView();" in switch_view_body


def test_storefront_umami_eu_cookieless_tracking_and_cnil_opt_out() -> None:
    """All storefront pages wire Umami Cloud EU + Cloudflare CSP, declarative CTAs, and opt-out."""
    expected_website_id = "04e5e74c-c86b-47b5-b70d-4ce83862ff82"
    expected_umami_hosts = {
        "cloud.umami.is",
        "gateway.umami.is",
        "api-gateway.umami.dev",
        "static.cloudflareinsights.com",
        "cloudflareinsights.com",
    }

    hand_authored_pages = (
        INDEX_HTML,
        TARIFS_HTML,
        DIAGNOSTIC_HTML,
        CONFIDENTIALITE_HTML,
        MENTIONS_HTML,
        CONDITIONS_HTML,
        SOURCES_HTML,
        NOT_FOUND_HTML,
    )
    for page_path in hand_authored_pages:
        html = page_path.read_text(encoding="utf-8")
        assert 'src="https://cloud.umami.is/script.js"' in html, (
            f"Missing Umami Cloud script on {page_path}"
        )
        assert f'data-website-id="{expected_website_id}"' in html, (
            f"Missing Umami website ID on {page_path}"
        )
        assert 'data-domains="vigilsite.com"' in html, f"Missing data-domains on {page_path}"
        assert 'data-do-not-track="true"' in html, f"Missing DNT flag on {page_path}"

        csp_match = re.search(
            r'http-equiv="Content-Security-Policy"\s+content="([^"]+)"',
            html,
            flags=re.DOTALL,
        )
        assert csp_match is not None
        csp_hosts = set(re.findall(r"https://([^/\s;'\"]+)", csp_match.group(1)))
        assert expected_umami_hosts.issubset(csp_hosts), (
            f"Missing Umami/Cloudflare hosts in CSP of {page_path}: {csp_hosts}"
        )

    # Declarative CTA events on primary landing, pricing, and diagnostic pages.
    index_html = INDEX_HTML.read_text(encoding="utf-8")
    for event_name in (
        "cta_platform_nav",
        "cta_platform_hero",
        "cta_platform_sandbox",
        "cta_platform_pricing",
        "cta_diagnostic_hero",
        "cta_diagnostic_tour",
    ):
        assert f'data-umami-event="{event_name}"' in index_html, (
            f"Missing declarative Umami event {event_name!r} in index.html"
        )

    assert 'data-umami-event="cta_platform_diagnostic"' in DIAGNOSTIC_HTML.read_text(
        encoding="utf-8"
    )
    assert 'data-umami-event="cta_platform_pricing"' in TARIFS_HTML.read_text(encoding="utf-8")

    # Programmatic safe trackers in existing JS controllers (still zero localStorage/cookies).
    assert "trackEvent(" in APP_JS.read_text(encoding="utf-8")
    assert "trackEvent(" in TARIFS_JS.read_text(encoding="utf-8")
    assert "trackEvent(" in (SANDBOX_DIR / "assets" / "diagnostic.js").read_text(encoding="utf-8")

    # Dedicated CNIL opt-out controller (assets/privacy.js) strictly scoped to "umami.disabled".
    privacy_js_path = SANDBOX_DIR / "assets" / "privacy.js"
    assert privacy_js_path.is_file(), f"Missing CNIL opt-out script: {privacy_js_path}"
    privacy_js = privacy_js_path.read_text(encoding="utf-8")
    for sink in _FORBIDDEN_DOM_SINKS:
        assert sink not in privacy_js, f"Forbidden DOM sink in privacy.js: {sink}"
    assert ".style." not in privacy_js
    assert "document.cookie" not in privacy_js
    assert "sessionStorage" not in privacy_js
    assert '"umami.disabled"' in privacy_js
    # Ensure localStorage calls only target the literal OPT_OUT_KEY ("umami.disabled").
    storage_keys = re.findall(
        r"localStorage\.(?:getItem|setItem|removeItem)\(([^,)]+)",
        privacy_js,
    )
    assert storage_keys, "privacy.js must manage the umami.disabled opt-out flag"
    assert all(arg.strip() in {"OPT_OUT_KEY", '"umami.disabled"'} for arg in storage_keys)

    privacy_html = CONFIDENTIALITE_HTML.read_text(encoding="utf-8")
    for token in (
        "Umami",
        "Cloudflare Web Analytics",
        "Allemagne",
        "Do Not Track",
        'id="analytics-optout-btn"',
        'id="analytics-optout-status"',
        'src="/assets/privacy.js"',
    ):
        assert token in privacy_html, f"Missing privacy opt-out element {token!r}"


def test_mobile_drawer_coverage_and_prelaunch_p1_hygiene() -> None:
    """Enforce mobile burger drawer on all non-404 pages and P1-6/7/9/10 invariants."""
    nav_js_path = SANDBOX_DIR / "assets" / "nav.js"
    assert nav_js_path.is_file(), f"Missing shared mobile drawer controller: {nav_js_path}"
    nav_js = nav_js_path.read_text(encoding="utf-8")
    for sink in _FORBIDDEN_DOM_SINKS:
        assert sink not in nav_js, f"Forbidden DOM sink in nav.js: {sink}"
    assert ".style." not in nav_js
    assert "localStorage" not in nav_js
    assert "sessionStorage" not in nav_js
    assert "document.cookie" not in nav_js

    # P1-3: Every storefront page (except 404.html) exposes the accessible mobile burger drawer.
    all_pages = sorted(p for p in SANDBOX_DIR.rglob("*.html") if p.name != "404.html")
    assert len(all_pages) >= 131
    for page_path in all_pages:
        html = page_path.read_text(encoding="utf-8")
        rel = page_path.relative_to(SANDBOX_DIR).as_posix()
        assert 'class="topbar topbar-has-drawer"' in html, f"Missing topbar-has-drawer in {rel}"
        assert 'id="mobile-menu-open"' in html, f"Missing #mobile-menu-open in {rel}"
        assert 'id="mobile-nav-drawer"' in html, f"Missing #mobile-nav-drawer in {rel}"
        assert 'id="mobile-drawer-backdrop"' in html, f"Missing #mobile-drawer-backdrop in {rel}"
        assert 'id="mobile-menu-close"' in html, f"Missing #mobile-menu-close in {rel}"
        has_drawer_script = (
            'src="./app.js"' in html
            or 'src="/assets/tarifs.js"' in html
            or 'src="/assets/nav.js"' in html
        )
        assert has_drawer_script, f"Missing mobile drawer script binding in {rel}"

    # P1-6: llms.txt reflects actual 5 000 SIRET diagnostic limit.
    llms_text = LLMS_TXT.read_text(encoding="utf-8")
    assert "Diagnostic CSV ICPE gratuit (jusqu'à 5 000 SIRET)" in llms_text
    assert "jusqu'à 500 SIRET" not in llms_text

    # P1-10: Production JSON Schema has zero 'Mock Schema' title residue.
    src_schema = json.loads(Path("sample/schema.json").read_text(encoding="utf-8"))
    pub_schema = json.loads(
        (SANDBOX_DIR / "schemas" / "v1" / "industrial-regulatory-act.schema.json").read_text(
            encoding="utf-8"
        )
    )
    assert src_schema["title"] == "VigilSite Industrial Regulatory Act (v1)"
    assert pub_schema == src_schema
    assert "Mock" not in pub_schema["title"]

    # P1-9: OpenAPI webhook example shows APMD OCR (not inspection report OCR).
    openapi_path = SANDBOX_DIR / "schemas" / "openapi.json"
    openapi_data = json.loads(openapi_path.read_text(encoding="utf-8"))
    webhook_example = openapi_data["webhooks"]["icpe.apmd.detected"]["post"]["requestBody"][
        "content"
    ]["application/json"]["example"]
    assert webhook_example["latest_ocr_event"]["act_type"] == "APMD_FORMAL_NOTICE"
    assert webhook_example["site_stats"]["ocr_documents_count"] == 1

    # P1-7 & P1-9: Guides have zero stale '10 SIRET' or false inspection OCR claims, and
    # every guide CTA uses a unique ?from= slug registered in app.js FROM_SLUG_PRESETS.
    guides_raw = Path("sample/seo_content/guides.json").read_text(encoding="utf-8")
    assert "10 SIRET" not in guides_raw
    assert "14 189 rapports analysés" not in guides_raw
    assert "APMD scannés (90,8 %) et rapports récents" not in guides_raw
    guides_data = json.loads(guides_raw)
    from_slugs: list[str] = []
    app_js_src = APP_JS.read_text(encoding="utf-8")
    for page in guides_data["pages"]:
        href = page["cta"]["primary_href"]
        m = re.search(r"\?from=([a-z0-9-]+)", href)
        assert m is not None, f"Missing ?from= slug in guide {page['slug']}"
        slug = m.group(1)
        from_slugs.append(slug)
        assert f'"{slug}":' in app_js_src, f"Unregistered ?from= preset {slug!r} in app.js"
    assert len(from_slugs) == len(set(from_slugs)), f"Duplicate guide ?from= slugs: {from_slugs}"
