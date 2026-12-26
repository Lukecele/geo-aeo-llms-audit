# 🤖 GEO & AEO Audit — AI Search Readiness & `llms.txt` Checker

[![Run on Apify](https://img.shields.io/badge/Apify_Store-Run_Live_Audit-00a67e?logo=apify&logoColor=white)](https://apify.com/accessguard-eaa/geo-aeo-llms-audit)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Audit any website for Generative Engine Optimization (GEO) & Answer Engine Optimization (AEO) — see how ChatGPT, Perplexity, Claude, and Google AI Overviews read, crawl, and cite your pages.**

> ☁️ **Run in the cloud with zero setup:** **[GEO & AEO Audit on Apify Store](https://apify.com/accessguard-eaa/geo-aeo-llms-audit)** (`from $3.00 / 1,000 results`) — live examples: **[Audit AI Docs & Validate /llms.txt](https://apify.com/accessguard-eaa/geo-aeo-llms-audit/examples/audit-ai-docs-llms-txt)** · **[Audit SaaS + Generate /llms.txt Draft](https://apify.com/accessguard-eaa/geo-aeo-llms-audit/examples/audit-saas-geo-readiness)**

Zero headless browsers, zero API keys, ultra-fast deterministic HTTP checks (256 MB RAM), and **fair Pay-per-Event billing** (unreachable URLs are logged to Key-Value Store `ERRORS` and **never charged**).

---

## 🎯 What It Checks (4 Pillars → 0–100 GEO Score)

### 1. AI Crawler Access (`robots.txt` — 12 Major AI Bots)
Parses your real `robots.txt` rules (respecting `User-agent` precedence, `Allow`/`Disallow` path specificity, and wildcards) for:
- **OpenAI:** `GPTBot`, `OAI-SearchBot`, `ChatGPT-User`
- **Anthropic:** `ClaudeBot`, `Claude-SearchBot`
- **Perplexity:** `PerplexityBot`
- **Google & Apple:** `Google-Extended`, `Applebot-Extended`
- **Meta, Amazon, ByteDance & Common Crawl:** `Meta-ExternalAgent`, `Amazonbot`, `Bytespider`, `CCBot`

Distinguishes **AI Search / Citation bots** (`OAI-SearchBot`, `PerplexityBot`, `Claude-SearchBot`, `ChatGPT-User`) from **AI Training bots** (`GPTBot`, `Google-Extended`, `CCBot`) — so blocking training crawlers does **not** unfairly penalize your search-citation readiness, while accidentally blocking `OAI-SearchBot` or `PerplexityBot` is flagged immediately.

### 2. `/llms.txt` & `/llms-full.txt` Validator, Sitemap Drift Check & Draft Generator
- Checks both `/llms.txt` and `/llms-full.txt` (HTTP 200, valid Markdown/plain text — rejects HTML soft-404 pages!).
- Validates spec elements: `# H1` project title, `> summary` blockquote, `## sections`, and Markdown links `[Title](url)`.
- **Sitemap Drift & Staleness Check (`sitemap_sync`):** Diffs same-domain `/llms.txt` links against `<urlset>` routes in `sitemap.xml` (normalizing trailing `/` and `.md`/`.html` extensions, while safely skipping `<sitemapindex>` files) and compares `/llms.txt` `Last-Modified` against the newest `<lastmod>` date in the sitemap to flag stale build artifacts (`LLMS_TXT_STALE`, `LLMS_TXT_UNLISTED_ROUTES`).
- **Auto-generates a ready-to-paste `llms.txt` draft** from your site's title, description, headings, and internal/sitemap links when `generateLlmsTxt` is enabled.

### 3. Structured Data & AI Directives (Schema.org / JSON-LD)
- Extracts and validates every `<script type="application/ld+json">` block (handling `@graph` and nested types like `Organization`, `WebSite`, `Article`, `FAQPage`, `Product`, `SoftwareApplication`, `HowTo`, `BreadcrumbList`).
- Checks `meta robots` (`noindex`, `noai`, `noimageai`), HTTP `X-Robots-Tag`, `<link rel="canonical">`, OpenGraph tags, and `/sitemap.xml`.

### 4. SSR Content Extractability & Citability
- Measures real server-rendered word count visible **without JavaScript** — detects empty SPA / JS-only shells (`<div id="root"></div>`) that AI crawlers cannot read.
- Evaluates heading hierarchy (`H1`–`H3`), lists/tables/FAQ patterns, and text-to-HTML ratio.

---

## 📥 Input Example

```json
{
  "urls": [
    "https://example.com",
    "https://docs.anthropic.com"
  ],
  "generateLlmsTxt": true,
  "checkSitemap": true,
  "timeoutSeconds": 15
}
```

---

## 📤 Example Output (JSON)

Each successfully audited URL returns one structured dataset item:

```json
{
  "url": "https://example.com/",
  "domain": "example.com",
  "geo_score": 61,
  "grade": "C",
  "subscores": {
    "ai_crawlers": 100,
    "llms_txt": 0,
    "structured_data": 30,
    "content_extractability": 78
  },
  "ai_crawlers": {
    "robots_txt_found": false,
    "search_bots_allowed": 4,
    "search_bots_total": 4,
    "training_bots_allowed": 8,
    "training_bots_total": 8,
    "bots": {
      "OAI-SearchBot": "allowed",
      "ChatGPT-User": "allowed",
      "PerplexityBot": "allowed",
      "Claude-SearchBot": "allowed",
      "GPTBot": "allowed",
      "ClaudeBot": "allowed",
      "Google-Extended": "allowed"
    }
  },
  "llms_txt": {
    "llms_txt_found": false,
    "llms_full_txt_found": false,
    "valid_format": false,
    "has_h1": false,
    "has_blockquote": false,
    "link_count": 0
  },
  "structured_data": {
    "jsonld_count": 0,
    "schema_types": [],
    "has_canonical": false,
    "has_open_graph": false,
    "blocks_ai_meta": false,
    "noindex": false
  },
  "content": {
    "word_count": 29,
    "h1_count": 1,
    "h2_count": 0,
    "list_count": 0,
    "table_count": 0,
    "likely_js_only_shell": false
  },
  "sitemap": {
    "checked": true,
    "found": false,
    "url": "https://example.com/sitemap.xml",
    "url_count": 0
  },
  "issues": [
    {
      "code": "MISSING_LLMS_TXT",
      "severity": "high",
      "category": "llms_txt",
      "title": "Missing /llms.txt file",
      "fix": "Publish a Markdown /llms.txt at the site root summarizing key pages and documentation (see generated_llms_txt)."
    },
    {
      "code": "MISSING_JSONLD_SCHEMA",
      "severity": "high",
      "category": "structured_data",
      "title": "No JSON-LD Schema.org structured data found",
      "fix": "Add JSON-LD markup (Organization, WebSite, Product/Article, and FAQPage) so answer engines can extract entities unambiguously."
    }
  ],
  "generated_llms_txt": "# Example Domain\n\n> Example Domain...\n\n## Key Pages\n- [Example Domain](https://example.com/)\n"
}
```

---

## ⚙️ Common Use Cases

- **SEO / GEO Agencies** — Batch-audit 50–100 client or prospect domains in seconds to produce instant AI Search Readiness scorecards and ready-to-deploy `llms.txt` drafts.
- **SaaS & Docs Teams** — Verify that Cloudflare/WAF/robots.txt changes haven't accidentally blocked `OAI-SearchBot`, `PerplexityBot`, or `Claude-SearchBot`.
- **Automated Monitoring (n8n / Make / CI)** — Schedule weekly checks and trigger Slack alerts if `geo_score` drops or JSON-LD breaks.

---

## ❓ FAQ

**Do I get charged if a URL fails to load or is blocked?**  
No. Unreachable, invalid, or oversized (>5 MB) URLs are recorded in the Key-Value Store (`ERRORS`) and are **not pushed as billable dataset items**.

**Why separate AI Search bots from AI Training bots?**  
Many sites intentionally disallow `GPTBot` or `Google-Extended` (training) while allowing `OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`, and `Claude-SearchBot` (live citation/search). Our scoring reflects this real-world distinction accurately.

**How is SSRF prevented?**  
Every initial URL and every redirect hop is DNS-resolved and verified against non-global IP ranges (`localhost`, private, loopback, link-local, multicast, reserved, unspecified) before fetching, with strict streaming size caps.

---

## 🔗 Related Actors & Author

- **Live Examples on Apify:** [Audit AI Docs & Validate /llms.txt](https://apify.com/accessguard-eaa/geo-aeo-llms-audit/examples/audit-ai-docs-llms-txt) · [Audit SaaS & Web Apps + Generate /llms.txt Draft](https://apify.com/accessguard-eaa/geo-aeo-llms-audit/examples/audit-saas-geo-readiness)
- **Related Apify Actors by the Same Author:**
  - **[AccessGuard — EAA & WCAG 2.1 Website & PDF Accessibility](https://apify.com/accessguard-eaa/accessguard-eaa)** — Pair with GEO & AEO Audit for a complete agency website audit covering EU accessibility (EAA/WCAG 2.1 AA) + PDF checks in EN/IT.
  - **[CiteGuard — Scientific Citation, DOI & Retraction Verifier](https://apify.com/accessguard-eaa/citeguard-apify)** — Catch LLM-hallucinated DOIs, Chimera mismatches, and retracted papers across 5 scholarly registries.
  - **[Paper Pulse — PubMed, bioRxiv & medRxiv Literature Scraper](https://apify.com/accessguard-eaa/paper-pulse-apify)** — Real-time biomedical literature & preprint search with automated clinical metrics extraction.
- **Author:** [Luca Celebrano](https://lucacelebrano.me/) (`luca.celebrano1@gmail.com`) · MIT License.
