"""Comprehensive tests for GEO & AEO AI Search Readiness Auditor."""

from __future__ import annotations

import pytest

from geo_aeo_audit.core import (
    analyze_page_data,
    audit_urls,
    parse_sitemap_xml,
    validate_llms_txt,
    validate_public_url,
)
from geo_aeo_audit.robots import evaluate_ai_crawlers


def test_robots_txt_distinguishes_search_and_training_bots_with_specificity() -> None:
    robots = """
    # Allow search bots, block training bots
    User-agent: GPTBot
    Disallow: /

    User-agent: Google-Extended
    Disallow: /

    User-agent: PerplexityBot
    Disallow: /private/
    Allow: /private/public-guide

    User-agent: *
    Allow: /

    Sitemap: https://example.com/sitemap.xml
    """
    res_root = evaluate_ai_crawlers(robots, path="/")
    assert res_root["robots_txt_found"] is True
    assert res_root["bots"]["GPTBot"] == "blocked"
    assert res_root["bots"]["Google-Extended"] == "blocked"
    assert res_root["bots"]["OAI-SearchBot"] == "allowed"
    assert res_root["bots"]["PerplexityBot"] == "allowed"
    assert res_root["search_bots_allowed"] == 4
    assert res_root["sitemaps_in_robots"] == ["https://example.com/sitemap.xml"]

    res_priv = evaluate_ai_crawlers(robots, path="/private/secret")
    assert res_priv["bots"]["PerplexityBot"] == "blocked"

    res_allow = evaluate_ai_crawlers(robots, path="/private/public-guide")
    assert res_allow["bots"]["PerplexityBot"] == "allowed"


def test_llms_txt_validator_accepts_markdown_and_rejects_html_soft_404() -> None:
    good = (
        200,
        {"content-type": "text/plain; charset=utf-8"},
        "# Acme Docs\n\n> Fast API documentation for Acme.\n\n## Guides\n- [Quickstart](https://acme.test/docs)\n- [API](https://acme.test/api)\n",
    )
    info = validate_llms_txt(good, None)
    assert info["llms_txt_found"] is True
    assert info["valid_format"] is True
    assert info["has_h1"] is True
    assert info["has_blockquote"] is True
    assert info["link_count"] == 2

    soft_404 = (
        200,
        {"content-type": "text/html; charset=utf-8"},
        "<!doctype html><html><body><h1>404 Not Found</h1></body></html>",
    )
    info_bad = validate_llms_txt(soft_404, None)
    assert info_bad["llms_txt_found"] is False
    assert info_bad["valid_format"] is False


def test_analyze_page_high_score_geo_ready_site() -> None:
    html = """
    <!doctype html>
    <html lang="en">
      <head>
        <title>Acme AI Platform</title>
        <meta name="description" content="Acme AI Platform helps researchers verify scientific references in real time.">
        <link rel="canonical" href="https://acme.test/">
        <meta property="og:title" content="Acme AI Platform">
        <meta property="og:description" content="Scientific citation integrity.">
        <script type="application/ld+json">
          {"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Acme"},{"@type":"FAQPage"}]}
        </script>
      </head>
      <body>
        <svg><title>Logo Icon</title></svg>
        <h1>Acme AI Platform</h1>
        <h2>Overview</h2>
        <p>""" + ("Deterministic verification across scholarly registries. " * 45) + """</p>
        <h2>Features</h2>
        <ul><li>Crossref</li><li>PubMed</li></ul>
        <a href="/docs">Documentation</a>
        <a href="/pricing">Pricing</a>
      </body>
    </html>
    """
    llms = (
        200,
        {"content-type": "text/markdown"},
        "# Acme AI Platform\n\n> Scientific citation verification.\n\n## Docs\n- [Docs](https://acme.test/docs)\n- [Pricing](https://acme.test/pricing)\n",
    )
    rep = analyze_page_data(
        final_url="https://acme.test/",
        http_status=200,
        headers={},
        html_text=html,
        robots_text="User-agent: *\nAllow: /\n",
        llms_resp=llms,
        llms_full_resp=llms,
        sitemap_info={"checked": True, "found": True, "url": "https://acme.test/sitemap.xml", "url_count": 12, "sample_urls": []},
        generate_llms=True,
    )
    assert rep["geo_score"] >= 90
    assert rep["grade"] == "A"
    assert rep["content"]["title"] == "Acme AI Platform"  # SVG title did not pollute page title
    assert "Organization" in rep["structured_data"]["schema_types"]
    assert "FAQPage" in rep["structured_data"]["schema_types"]
    assert rep["issues"] == []
    assert rep["generated_llms_txt"].startswith("# Acme AI Platform")


def test_analyze_page_detects_spa_shell_and_blocked_ai_bots() -> None:
    spa_html = """
    <!doctype html>
    <html>
      <head>
        <meta name="robots" content="noindex, noai">
      </head>
      <body>
        <div id="root"></div>
        <noscript>You need to enable JavaScript to run this app.</noscript>
      </body>
    </html>
    """
    rep = analyze_page_data(
        final_url="https://spa.test/",
        http_status=200,
        headers={},
        html_text=spa_html,
        robots_text="User-agent: *\nDisallow: /\n",
        llms_resp=None,
        llms_full_resp=None,
        sitemap_info={"checked": True, "found": False, "url": "https://spa.test/sitemap.xml", "url_count": 0, "sample_urls": []},
        generate_llms=True,
    )
    codes = {i["code"] for i in rep["issues"]}
    assert "NOINDEX_DIRECTIVE" in codes
    assert "AI_SEARCH_BOTS_BLOCKED" in codes
    assert "JS_ONLY_SHELL_DETECTED" in codes
    assert "META_NOAI_DIRECTIVE" in codes
    assert "MISSING_LLMS_TXT" in codes
    assert "MISSING_JSONLD_SCHEMA" in codes
    assert rep["grade"] == "F"
    assert rep["geo_score"] < 20


def test_ssrf_blocks_non_global_ips_and_fair_billing_skips_errors() -> None:
    for bad in ("http://localhost:8000", "http://127.0.0.1/", "http://0.0.0.0/", "http://169.254.169.254/latest", "file:///etc/passwd"):
        with pytest.raises(ValueError):
            validate_public_url(bad)

    rows, errors = audit_urls({"urls": ["http://127.0.0.1/internal"]})
    assert rows == []
    assert len(errors) == 1
    assert "127.0.0.1" in errors[0]["url"]


def test_llms_txt_sitemap_drift_and_staleness_normalizes_md_and_flags_orphans() -> None:
    sitemap_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>https://acme.test/</loc><lastmod>2026-12-01</lastmod></url>
      <url><loc>https://www.acme.test/docs/intro/</loc><lastmod>2026-12-20T10:00:00Z</lastmod></url>
      <url><loc>https://acme.test/pricing</loc><lastmod>2026-12-10</lastmod></url>
    </urlset>
    """
    sm_info = parse_sitemap_xml(sitemap_xml, "https://acme.test/sitemap.xml")
    assert sm_info["is_index"] is False
    assert sm_info["url_count"] == 3
    assert sm_info["latest_lastmod"] == "2026-12-20"

    llms = (
        200,
        {
            "content-type": "text/plain; charset=utf-8",
            "last-modified": "Tue, 01 Dec 2026 00:00:00 GMT",
        },
        (
            "# Acme Docs\n\n> Docs summary.\n\n## Guides\n"
            "- [Intro](https://acme.test/docs/intro.md)\n"
            "- [Legacy Removed Page](https://acme.test/docs/old-endpoint)\n"
            "- [Full](https://acme.test/llms-full.txt)\n"
            "- [GitHub](https://github.com/acme/repo)\n"
        ),
    )
    rep = analyze_page_data(
        final_url="https://acme.test/",
        http_status=200,
        headers={},
        html_text="<html><head><title>Acme</title></head><body><h1>Acme</h1></body></html>",
        robots_text="User-agent: *\nAllow: /\n",
        llms_resp=llms,
        llms_full_resp=None,
        sitemap_info=sm_info,
        generate_llms=False,
    )
    sync = rep["llms_txt"]["sitemap_sync"]
    assert sync["route_drift_checked"] is True
    assert sync["internal_links_checked"] == 2  # intro.md + old-endpoint (ignored llms-full.txt & github.com)
    assert sync["matched_sitemap_urls"] == 1  # /docs/intro.md matched /docs/intro/
    assert sync["orphan_llms_url_count"] == 1
    assert sync["orphan_llms_urls"] == ["https://acme.test/docs/old-endpoint"]
    assert sync["sitemap_coverage_pct"] == 33.3
    assert sync["llms_last_modified"] == "2026-12-01"
    assert sync["sitemap_latest_lastmod"] == "2026-12-20"
    assert sync["stale_days"] == 19
    assert sync["potentially_stale"] is True

    codes = {i["code"] for i in rep["issues"]}
    assert "LLMS_TXT_STALE" in codes
    assert "LLMS_TXT_UNLISTED_ROUTES" in codes


def test_llms_txt_sitemap_index_avoids_false_positive_orphans() -> None:
    sitemap_index_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <sitemap><loc>https://acme.test/sitemap-0.xml</loc><lastmod>2026-12-22</lastmod></sitemap>
    </sitemapindex>
    """
    sm_info = parse_sitemap_xml(sitemap_index_xml, "https://acme.test/sitemap.xml")
    assert sm_info["is_index"] is True
    assert sm_info["urls"] == []

    llms = (
        200,
        {
            "content-type": "text/markdown",
            "last-modified": "Tue, 22 Dec 2026 08:00:00 GMT",
        },
        "# Acme\n\n> Summary.\n\n## Pages\n- [Docs](https://acme.test/docs)\n",
    )
    rep = analyze_page_data(
        final_url="https://acme.test/",
        http_status=200,
        headers={},
        html_text="<html><head><title>Acme</title></head><body><h1>Acme</h1></body></html>",
        robots_text="User-agent: *\nAllow: /\n",
        llms_resp=llms,
        llms_full_resp=None,
        sitemap_info=sm_info,
        generate_llms=False,
    )
    sync = rep["llms_txt"]["sitemap_sync"]
    assert sync["route_drift_checked"] is False
    assert sync["skipped_reason"] == "sitemap_is_index"
    assert sync["orphan_llms_url_count"] == 0
    assert sync["potentially_stale"] is False
    codes = {i["code"] for i in rep["issues"]}
    assert "LLMS_TXT_UNLISTED_ROUTES" not in codes
    assert "LLMS_TXT_STALE" not in codes
