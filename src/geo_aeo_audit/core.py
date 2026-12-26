"""Core GEO & AEO AI Search Readiness auditing engine (SSRF-safe, bounded streaming)."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from .robots import evaluate_ai_crawlers

MAX_HTML_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_AUX_BYTES = 1 * 1024 * 1024   # 1 MB for robots.txt, llms.txt, sitemap.xml
USER_AGENT = "GeoAeoAuditBot/0.1 (+https://apify.com/accessguard-eaa/geo-aeo-llms-audit)"

HIGH_VALUE_SCHEMA_TYPES = {
    "Organization",
    "WebSite",
    "WebPage",
    "Article",
    "NewsArticle",
    "BlogPosting",
    "ScholarlyArticle",
    "MedicalWebPage",
    "FAQPage",
    "HowTo",
    "Product",
    "SoftwareApplication",
    "Service",
    "Person",
    "LocalBusiness",
    "BreadcrumbList",
}

_SPA_ROOT_RE = re.compile(
    r'<div[^>]+id=["\'](?:root|app|__next|__nuxt)["\'][^>]*>\s*</div>',
    re.IGNORECASE,
)
_JS_REQUIRED_RE = re.compile(
    r"(?:enable javascript|javascript is required|you need to enable javascript)",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+|/[^)\s]*)\)")
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_SITEMAP_LASTMOD_RE = re.compile(r"<lastmod>\s*([^<\s]+)\s*</lastmod>", re.IGNORECASE)
_STALE_THRESHOLD_DAYS = 7


def _parse_date_utc(raw: str | None) -> datetime | None:
    """Parse HTTP Last-Modified or ISO-8601 sitemap lastmod into a UTC datetime."""
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None
    # ISO-8601 (YYYY-MM-DD or full timestamp)
    iso = val[:-1] + "+00:00" if val.endswith(("Z", "z")) else val
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass
    # RFC 2822 / HTTP-date (Last-Modified)
    try:
        dt = parsedate_to_datetime(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _normalize_host(host: str | None) -> str:
    h = (host or "").lower().strip()
    return h[4:] if h.startswith("www.") else h


def _normalize_route_key(raw_url: str, base_url: str) -> tuple[str, str] | None:
    """Normalize a URL into (host, canonical_path) for llms.txt vs sitemap diffing.

    Strips trailing slashes and common docs extensions (.md, .mdx, .html, .htm, /index.*)
    so Markdown-linked llms.txt routes (e.g. /docs/intro.md) match HTML sitemap routes (/docs/intro).
    """
    resolved = urljoin(base_url, (raw_url or "").strip())
    parsed = urlparse(resolved)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = _normalize_host(parsed.hostname)
    path = (parsed.path or "/").strip().lower()
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    for suffix in ("/index.html", "/index.htm", "/index.md", "/index.mdx"):
        if path.endswith(suffix):
            path = path[: -len(suffix)] or "/"
            break
    for ext in (".mdx", ".md", ".html", ".htm"):
        if path.endswith(ext) and len(path) > len(ext):
            path = path[: -len(ext)]
            break
    if not path:
        path = "/"
    return host, path


def parse_sitemap_xml(sm_body: str, sm_url: str) -> dict[str, Any]:
    """Parse XML sitemap (<urlset> or <sitemapindex>) for routes and latest <lastmod>."""
    lower = (sm_body or "").lower()
    is_index = "<sitemapindex" in lower and "<urlset" not in lower
    locs = _SITEMAP_LOC_RE.findall(sm_body or "")
    lastmods_raw = _SITEMAP_LASTMOD_RE.findall(sm_body or "")
    parsed_dates = [dt for lm in lastmods_raw if (dt := _parse_date_utc(lm)) is not None]
    latest_dt = max(parsed_dates) if parsed_dates else None
    return {
        "checked": True,
        "found": True,
        "url": sm_url,
        "is_index": is_index,
        "url_count": len(locs),
        "latest_lastmod": latest_dt.date().isoformat() if latest_dt else None,
        "sample_urls": locs[:15],
        "urls": [] if is_index else locs,
    }


def evaluate_llms_sitemap_sync(
    *,
    llms_resp: tuple[int, dict[str, str], str] | None,
    llms_links: list[tuple[str, str]],
    llms_found: bool,
    sitemap_info: dict[str, Any],
    final_url: str,
) -> dict[str, Any]:
    """Cross-check /llms.txt links & Last-Modified against sitemap.xml <urlset> & <lastmod>."""
    llms_headers = llms_resp[1] if (llms_found and llms_resp) else {}
    llms_lm_raw = llms_headers.get("last-modified")
    llms_dt = _parse_date_utc(llms_lm_raw)
    sm_lm_raw = sitemap_info.get("latest_lastmod")
    sm_dt = _parse_date_utc(sm_lm_raw)

    stale_days: int | None = None
    potentially_stale: bool | None = None
    if llms_dt and sm_dt:
        lag_days = (sm_dt - llms_dt).days
        stale_days = max(0, lag_days)
        potentially_stale = lag_days > _STALE_THRESHOLD_DAYS

    sitemap_urls: list[str] = sitemap_info.get("urls") or []
    is_index = bool(sitemap_info.get("is_index"))
    route_drift_checked = bool(llms_found and sitemap_info.get("found") and not is_index and sitemap_urls)

    internal_links_checked = 0
    matched_sitemap_urls = 0
    orphan_llms_urls: list[str] = []
    sitemap_coverage_pct: float | None = None

    if route_drift_checked:
        site_host = _normalize_host(urlparse(final_url).hostname)
        sitemap_keys: set[tuple[str, str]] = set()
        for surl in sitemap_urls:
            key = _normalize_route_key(surl, final_url)
            if key and key[0] == site_host:
                sitemap_keys.add(key)

        seen_llms_keys: set[tuple[str, str]] = set()
        ignored_paths = {"/llms.txt", "/llms-full.txt"}
        for _, href in llms_links:
            resolved = urljoin(final_url, href)
            parsed_href = urlparse(resolved)
            if (parsed_href.path or "").lower() in ignored_paths:
                continue
            key = _normalize_route_key(resolved, final_url)
            if not key or key[0] != site_host or key in seen_llms_keys:
                continue
            seen_llms_keys.add(key)
            internal_links_checked += 1
            if key in sitemap_keys:
                matched_sitemap_urls += 1
            else:
                orphan_llms_urls.append(resolved)

        if sitemap_keys:
            sitemap_coverage_pct = round((matched_sitemap_urls / len(sitemap_keys)) * 100.0, 1)

    return {
        "route_drift_checked": route_drift_checked,
        "skipped_reason": (
            "sitemap_is_index"
            if (llms_found and sitemap_info.get("found") and is_index)
            else None
        ),
        "internal_links_checked": internal_links_checked,
        "matched_sitemap_urls": matched_sitemap_urls,
        "orphan_llms_url_count": len(orphan_llms_urls),
        "orphan_llms_urls": orphan_llms_urls[:20],
        "sitemap_coverage_pct": sitemap_coverage_pct,
        "llms_last_modified": llms_dt.date().isoformat() if llms_dt else None,
        "sitemap_latest_lastmod": sm_dt.date().isoformat() if sm_dt else None,
        "stale_days": stale_days,
        "potentially_stale": potentially_stale,
    }


def validate_public_url(url: str) -> str:
    """Validate URL scheme and block non-global / SSRF IP targets."""
    clean = (url or "").strip()
    if not clean:
        raise ValueError("URL is required.")
    if not re.match(r"^https?://", clean, re.IGNORECASE):
        clean = f"https://{clean}"
    parsed = urlparse(clean)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only valid http:// and https:// URLs are supported.")
    host = parsed.hostname.lower().strip("[]")
    if host in {"localhost", "0.0.0.0"} or host.endswith(".local"):
        raise ValueError("Private or localhost URLs cannot be audited.")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}'.") from exc
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Refusing to fetch non-public IP address for '{host}'.")
    return clean


def _fetch_bounded(
    client: httpx.Client,
    url: str,
    *,
    max_bytes: int,
) -> tuple[int, str, dict[str, str], str]:
    """Fetch a public URL safely with per-hop SSRF validation and streaming size cap.

    Returns ``(status_code, final_url, lower_headers, decoded_text)``.
    """
    current = validate_public_url(url)
    for _ in range(6):
        with client.stream("GET", current) as resp:
            if resp.status_code in {301, 302, 303, 307, 308}:
                loc = resp.headers.get("location")
                if not loc:
                    break
                current = validate_public_url(urljoin(str(resp.url), loc))
                continue
            headers = {k.lower(): v for k, v in resp.headers.items()}
            cl = headers.get("content-length")
            if cl and cl.isdigit() and int(cl) > max_bytes:
                raise ValueError(f"Remote resource exceeds {max_bytes // (1024 * 1024)} MB size limit.")
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Remote resource exceeds {max_bytes // (1024 * 1024)} MB size limit.")
                chunks.append(chunk)
            raw = b"".join(chunks)
            encoding = resp.encoding or "utf-8"
            return resp.status_code, str(resp.url), headers, raw.decode(encoding, errors="replace")
    raise ValueError("Too many redirects (>6) while fetching URL.")


def _fetch_optional_text(
    client: httpx.Client,
    url: str,
    *,
    max_bytes: int = MAX_AUX_BYTES,
) -> tuple[int, dict[str, str], str] | None:
    try:
        status, _, headers, text = _fetch_bounded(client, url, max_bytes=max_bytes)
        if status == 200:
            return status, headers, text
        return None
    except Exception:
        return None


def _collect_schema_types(obj: Any, out: set[str]) -> None:
    if isinstance(obj, dict):
        t_val = obj.get("@type")
        if isinstance(t_val, str) and t_val.strip():
            out.add(t_val.strip())
        elif isinstance(t_val, list):
            for entry in t_val:
                if isinstance(entry, str) and entry.strip():
                    out.add(entry.strip())
        for v in obj.values():
            _collect_schema_types(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_schema_types(item, out)


class _GeoHTMLParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = (urlparse(base_url).hostname or "").lower()
        self._ignore_depth = 0
        self._svg_depth = 0
        self.in_title = False
        self.title_parts: list[str] = []
        self.meta_description = ""
        self.meta_robots: list[str] = []
        self.og_tags: dict[str, str] = {}
        self.canonical_url = ""
        self.in_jsonld = False
        self._jsonld_buf: list[str] = []
        self.jsonld_raw_blocks: list[str] = []
        self.h1_list: list[str] = []
        self.h2_list: list[str] = []
        self.h3_list: list[str] = []
        self._heading_tag: str | None = None
        self._heading_buf: list[str] = []
        self.list_count = 0
        self.table_count = 0
        self.text_parts: list[str] = []
        self.in_link = False
        self._link_href = ""
        self._link_text: list[str] = []
        self.internal_links: list[tuple[str, str]] = []
        self._seen_hrefs: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tl = tag.lower()
        ad = {k.lower(): (v or "") for k, v in attrs}

        if tl == "svg":
            self._svg_depth += 1
            self._ignore_depth += 1
            return
        if tl == "script":
            stype = ad.get("type", "").strip().lower()
            if "ld+json" in stype:
                self.in_jsonld = True
                self._jsonld_buf = []
            self._ignore_depth += 1
            return
        if tl in {"style", "noscript", "template"}:
            self._ignore_depth += 1
            return

        if tl == "title" and self._svg_depth == 0:
            self.in_title = True
        elif tl == "meta":
            name = ad.get("name", "").strip().lower()
            prop = ad.get("property", "").strip().lower()
            content = ad.get("content", "").strip()
            if name == "description" and content and not self.meta_description:
                self.meta_description = content
            elif name in {"robots", "googlebot", "bingbot", "gptbot", "ccbot"} and content:
                self.meta_robots.append(f"{name}:{content.lower()}")
            elif prop.startswith("og:") and content:
                self.og_tags[prop] = content
        elif tl == "link":
            rels = {r.strip().lower() for r in ad.get("rel", "").split()}
            if "canonical" in rels and ad.get("href", "").strip():
                self.canonical_url = urljoin(self.base_url, ad["href"].strip())
        elif tl in {"h1", "h2", "h3"}:
            self._heading_tag = tl
            self._heading_buf = []
        elif tl in {"ul", "ol"}:
            self.list_count += 1
        elif tl == "table":
            self.table_count += 1
        elif tl == "a":
            href = ad.get("href", "").strip()
            if href and not href.startswith(("#", "mailto:", "tel:", "javascript:")):
                self.in_link = True
                self._link_href = urljoin(self.base_url, href)
                self._link_text = []

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if tl == "svg":
            if self._svg_depth > 0:
                self._svg_depth -= 1
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
            return
        if tl == "script":
            if self.in_jsonld:
                self.jsonld_raw_blocks.append("".join(self._jsonld_buf).strip())
                self.in_jsonld = False
                self._jsonld_buf = []
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
            return
        if tl in {"style", "noscript", "template"}:
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
            return
        if tl == "title" and self._svg_depth == 0:
            self.in_title = False
        elif tl in {"h1", "h2", "h3"} and self._heading_tag == tl:
            txt = " ".join("".join(self._heading_buf).split())[:140]
            if txt:
                if tl == "h1":
                    self.h1_list.append(txt)
                elif tl == "h2":
                    self.h2_list.append(txt)
                else:
                    self.h3_list.append(txt)
            self._heading_tag = None
            self._heading_buf = []
        elif tl == "a" and self.in_link:
            txt = " ".join("".join(self._link_text).split())[:90]
            parsed = urlparse(self._link_href)
            if (
                parsed.scheme in {"http", "https"}
                and (parsed.hostname or "").lower() == self.base_host
                and self._link_href not in self._seen_hrefs
                and len(self.internal_links) < 25
            ):
                self._seen_hrefs.add(self._link_href)
                self.internal_links.append((txt or parsed.path or "/", self._link_href))
            self.in_link = False
            self._link_href = ""
            self._link_text = []

    def handle_data(self, data: str) -> None:
        if self.in_jsonld:
            self._jsonld_buf.append(data)
            return
        if self.in_title:
            self.title_parts.append(data)
        if self._heading_tag:
            self._heading_buf.append(data)
        if self.in_link:
            self._link_text.append(data)
        if self._ignore_depth == 0:
            self.text_parts.append(data)


def validate_llms_txt(
    llms_resp: tuple[int, dict[str, str], str] | None,
    llms_full_resp: tuple[int, dict[str, str], str] | None,
) -> dict[str, Any]:
    """Validate /llms.txt and /llms-full.txt (rejecting HTML soft-404s)."""
    def _is_valid_text(resp: tuple[int, dict[str, str], str] | None) -> tuple[bool, str]:
        if not resp:
            return False, ""
        _, headers, body = resp
        ctype = headers.get("content-type", "").lower()
        stripped = body.lstrip()
        if "text/html" in ctype or stripped[:40].lower().startswith(("<!doctype html", "<html")):
            return False, ""
        if len(stripped) < 15:
            return False, ""
        return True, body

    found, body = _is_valid_text(llms_resp)
    full_found, full_body = _is_valid_text(llms_full_resp)

    has_h1 = bool(re.search(r"(?m)^#\s+\S+", body)) if found else False
    has_blockquote = bool(re.search(r"(?m)^>\s+\S+", body)) if found else False
    has_h2 = bool(re.search(r"(?m)^##\s+\S+", body)) if found else False
    links = _MD_LINK_RE.findall(body) if found else []
    valid_format = bool(found and has_h1 and (has_blockquote or len(links) >= 1))

    return {
        "llms_txt_found": found,
        "llms_full_txt_found": full_found,
        "valid_format": valid_format,
        "has_h1": has_h1,
        "has_blockquote": has_blockquote,
        "has_sections": has_h2,
        "link_count": len(links),
        "char_count": len(body) if found else 0,
        "llms_full_char_count": len(full_body) if full_found else 0,
    }


def generate_llms_txt_draft(
    *,
    title: str,
    description: str,
    final_url: str,
    h2_headings: list[str],
    internal_links: list[tuple[str, str]],
    sitemap_urls: list[str],
) -> str:
    """Generate a clean, standards-compliant /llms.txt Markdown draft."""
    host = urlparse(final_url).hostname or final_url
    clean_title = (title or host).strip()
    clean_desc = (description or f"Official website and documentation for {clean_title}.").strip()

    lines = [
        f"# {clean_title}",
        "",
        f"> {clean_desc}",
        "",
        "## Key Pages",
        f"- [Home]({final_url})",
    ]
    seen = {final_url.rstrip("/")}
    added = 0
    for label, href in internal_links:
        norm = href.rstrip("/")
        if norm in seen:
            continue
        seen.add(norm)
        safe_label = label.replace("[", "").replace("]", "").strip() or urlparse(href).path or "Page"
        lines.append(f"- [{safe_label}]({href})")
        added += 1
        if added >= 12:
            break

    if added < 8 and sitemap_urls:
        for surl in sitemap_urls:
            norm = surl.rstrip("/")
            if norm in seen:
                continue
            seen.add(norm)
            slug = urlparse(surl).path.strip("/").replace("-", " ").replace("_", " ").title() or "Page"
            lines.append(f"- [{slug[:60]}]({surl})")
            added += 1
            if added >= 12:
                break

    if h2_headings:
        lines.extend(["", "## Main Topics"])
        for h in h2_headings[:8]:
            lines.append(f"- {h}")

    return "\n".join(lines) + "\n"


def _grade_from_score(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def analyze_page_data(
    *,
    final_url: str,
    http_status: int,
    headers: dict[str, str],
    html_text: str,
    robots_text: str | None,
    llms_resp: tuple[int, dict[str, str], str] | None,
    llms_full_resp: tuple[int, dict[str, str], str] | None,
    sitemap_info: dict[str, Any],
    generate_llms: bool = True,
) -> dict[str, Any]:
    """Pure deterministic GEO/AEO analyzer (easy to unit-test offline)."""
    parsed = urlparse(final_url)
    domain = (parsed.hostname or "").lower()
    path = parsed.path or "/"

    parser = _GeoHTMLParser(final_url)
    parser.feed(html_text or "")
    parser.close()

    # 1. AI crawlers
    ai_crawlers = evaluate_ai_crawlers(robots_text, path=path)
    search_ratio = ai_crawlers["search_bots_allowed"] / max(1, ai_crawlers["search_bots_total"])
    train_ratio = ai_crawlers["training_bots_allowed"] / max(1, ai_crawlers["training_bots_total"])
    crawler_score = round(search_ratio * 85 + train_ratio * 15)

    # 2. llms.txt + sitemap sync / staleness check
    llms_info = validate_llms_txt(llms_resp, llms_full_resp)
    llms_links = _MD_LINK_RE.findall(llms_resp[2]) if (llms_info["llms_txt_found"] and llms_resp) else []
    sitemap_sync = evaluate_llms_sitemap_sync(
        llms_resp=llms_resp,
        llms_links=llms_links,
        llms_found=llms_info["llms_txt_found"],
        sitemap_info=sitemap_info,
        final_url=final_url,
    )
    llms_info["sitemap_sync"] = sitemap_sync

    llms_score = 0
    if llms_info["llms_txt_found"]:
        llms_score += 60
        if llms_info["valid_format"]:
            llms_score += 20
        if llms_info["has_blockquote"] and llms_info["link_count"] >= 2:
            llms_score += 10
    if llms_info["llms_full_txt_found"]:
        llms_score += 10
    llms_score = min(100, llms_score)

    # 3. Structured data & directives
    schema_types_set: set[str] = set()
    valid_jsonld = 0
    invalid_jsonld = 0
    for block in parser.jsonld_raw_blocks:
        if not block:
            continue
        try:
            obj = json.loads(block)
            valid_jsonld += 1
            _collect_schema_types(obj, schema_types_set)
        except Exception:
            invalid_jsonld += 1

    schema_types = sorted(schema_types_set)
    high_val_hits = [t for t in schema_types if t in HIGH_VALUE_SCHEMA_TYPES]
    x_robots = headers.get("x-robots-tag", "").lower()
    all_robots_directives = " ".join(parser.meta_robots) + " " + x_robots
    noindex = "noindex" in all_robots_directives
    blocks_ai_meta = any(tok in all_robots_directives for tok in ("noai", "noimageai"))
    has_og = bool(parser.og_tags.get("og:title") and (parser.og_tags.get("og:description") or parser.og_tags.get("og:image")))

    sd_score = 0
    if valid_jsonld > 0:
        sd_score += 45
        sd_score += min(20, len(high_val_hits) * 10)
    if parser.canonical_url:
        sd_score += 10
    if has_og:
        sd_score += 10
    if sitemap_info.get("found"):
        sd_score += 15
    if noindex:
        sd_score -= 60
    if blocks_ai_meta:
        sd_score -= 40
    sd_score = max(0, min(100, sd_score))

    # 4. Content extractability (SSR)
    visible_text = " ".join(" ".join(parser.text_parts).split())
    words = visible_text.split()
    word_count = len(words)
    page_title = " ".join("".join(parser.title_parts).split())
    likely_js_shell = bool(
        word_count < 40
        and (_SPA_ROOT_RE.search(html_text or "") or _JS_REQUIRED_RE.search(html_text or ""))
    )
    html_len = max(1, len(html_text or ""))
    text_to_html_ratio = round(len(visible_text) / html_len, 3)

    content_score = 0
    if word_count >= 250:
        content_score += 40
    elif word_count >= 80:
        content_score += 28
    elif word_count >= 25:
        content_score += 16
    if len(parser.h1_list) == 1:
        content_score += 15
    elif len(parser.h1_list) > 1:
        content_score += 8
    if len(parser.h2_list) >= 2:
        content_score += 15
    elif len(parser.h2_list) == 1:
        content_score += 8
    if parser.list_count > 0 or parser.table_count > 0:
        content_score += 15
    if page_title and parser.meta_description:
        content_score += 15
    elif page_title or parser.meta_description:
        content_score += 8
    if likely_js_shell:
        content_score -= 60
    content_score = max(0, min(100, content_score))

    # Weighted GEO/AEO overall score
    geo_score = round(
        crawler_score * 0.30
        + llms_score * 0.20
        + sd_score * 0.25
        + content_score * 0.25
    )
    geo_score = max(0, min(100, geo_score))
    grade = _grade_from_score(geo_score)

    # Prioritized issues
    issues: list[dict[str, str]] = []
    if noindex:
        issues.append(
            {
                "code": "NOINDEX_DIRECTIVE",
                "severity": "critical",
                "category": "structured_data",
                "title": "Page has a noindex directive",
                "fix": "Remove 'noindex' from <meta name='robots'> and X-Robots-Tag headers so search & AI answer engines can index this page.",
            }
        )
    if ai_crawlers["blocked_search_bots"]:
        blocked_str = ", ".join(ai_crawlers["blocked_search_bots"])
        issues.append(
            {
                "code": "AI_SEARCH_BOTS_BLOCKED",
                "severity": "critical",
                "category": "ai_crawlers",
                "title": f"AI search/citation bots blocked in robots.txt: {blocked_str}",
                "fix": f"Allow {blocked_str} in robots.txt if you want ChatGPT Search, Perplexity, and Claude to cite your pages (you can still disallow training bots separately).",
            }
        )
    if likely_js_shell:
        issues.append(
            {
                "code": "JS_ONLY_SHELL_DETECTED",
                "severity": "critical",
                "category": "content_extractability",
                "title": "Page appears to be an empty client-side JavaScript shell",
                "fix": "Enable Server-Side Rendering (SSR) or static pre-rendering so AI crawlers (which rarely execute JS) can extract your content.",
            }
        )
    if blocks_ai_meta:
        issues.append(
            {
                "code": "META_NOAI_DIRECTIVE",
                "severity": "high",
                "category": "structured_data",
                "title": "Page declares noai / noimageai meta or header directive",
                "fix": "Remove noai directives if you want generative answer engines to summarize and cite this content.",
            }
        )
    if not llms_info["llms_txt_found"]:
        issues.append(
            {
                "code": "MISSING_LLMS_TXT",
                "severity": "high",
                "category": "llms_txt",
                "title": "Missing /llms.txt file",
                "fix": "Publish a Markdown /llms.txt at the site root summarizing key pages and documentation (ready-to-use draft provided in generated_llms_txt).",
            }
        )
    elif not llms_info["valid_format"]:
        issues.append(
            {
                "code": "INVALID_LLMS_TXT_FORMAT",
                "severity": "medium",
                "category": "llms_txt",
                "title": "/llms.txt exists but does not follow the llms.txt Markdown spec",
                "fix": "Start /llms.txt with '# Project Name', a '> summary' blockquote, and '## Section' Markdown links.",
            }
        )
    if sitemap_sync["potentially_stale"]:
        issues.append(
            {
                "code": "LLMS_TXT_STALE",
                "severity": "low",
                "category": "llms_txt",
                "title": (
                    f"/llms.txt Last-Modified ({sitemap_sync['llms_last_modified']}) lags behind "
                    f"sitemap <lastmod> ({sitemap_sync['sitemap_latest_lastmod']}) by {sitemap_sync['stale_days']} days"
                ),
                "fix": "Regenerate /llms.txt during your docs/site build so new or updated routes stay in sync with sitemap.xml.",
            }
        )
    if sitemap_sync["route_drift_checked"] and sitemap_sync["orphan_llms_url_count"] > 0:
        issues.append(
            {
                "code": "LLMS_TXT_UNLISTED_ROUTES",
                "severity": "low",
                "category": "llms_txt",
                "title": f"{sitemap_sync['orphan_llms_url_count']} same-domain link(s) in /llms.txt are not present in sitemap.xml",
                "fix": "Review llms_txt.sitemap_sync.orphan_llms_urls to remove renamed/dead routes or add missing canonical pages to sitemap.xml.",
            }
        )
    if valid_jsonld == 0:
        issues.append(
            {
                "code": "MISSING_JSONLD_SCHEMA",
                "severity": "high",
                "category": "structured_data",
                "title": "No valid JSON-LD Schema.org structured data found",
                "fix": "Add JSON-LD markup (Organization, WebSite, Product/Article, FAQPage) so answer engines extract verified entities unambiguously.",
            }
        )
    if invalid_jsonld > 0:
        issues.append(
            {
                "code": "INVALID_JSONLD_SYNTAX",
                "severity": "medium",
                "category": "structured_data",
                "title": f"{invalid_jsonld} JSON-LD script block(s) contain invalid JSON",
                "fix": "Fix malformed JSON syntax inside <script type='application/ld+json'> blocks.",
            }
        )
    if not parser.meta_description:
        issues.append(
            {
                "code": "MISSING_META_DESCRIPTION",
                "severity": "medium",
                "category": "content_extractability",
                "title": "Missing <meta name='description'>",
                "fix": "Add a concise 120-160 character factual meta description summarizing the page.",
            }
        )
    if not parser.canonical_url:
        issues.append(
            {
                "code": "MISSING_CANONICAL",
                "severity": "low",
                "category": "structured_data",
                "title": "Missing <link rel='canonical'> tag",
                "fix": "Declare a self-referencing canonical URL to consolidate citation signals.",
            }
        )
    if sitemap_info.get("checked") and not sitemap_info.get("found"):
        issues.append(
            {
                "code": "MISSING_XML_SITEMAP",
                "severity": "low",
                "category": "structured_data",
                "title": "No XML sitemap found in robots.txt or /sitemap.xml",
                "fix": "Publish /sitemap.xml and declare 'Sitemap: https://yourdomain/sitemap.xml' in robots.txt.",
            }
        )

    draft = (
        generate_llms_txt_draft(
            title=page_title,
            description=parser.meta_description or parser.og_tags.get("og:description", ""),
            final_url=final_url,
            h2_headings=parser.h2_list,
            internal_links=parser.internal_links,
            sitemap_urls=sitemap_info.get("sample_urls") or [],
        )
        if generate_llms
        else None
    )

    return {
        "url": final_url,
        "domain": domain,
        "http_status": http_status,
        "geo_score": geo_score,
        "grade": grade,
        "subscores": {
            "ai_crawlers": crawler_score,
            "llms_txt": llms_score,
            "structured_data": sd_score,
            "content_extractability": content_score,
        },
        "ai_crawlers": ai_crawlers,
        "llms_txt": llms_info,
        "structured_data": {
            "jsonld_count": valid_jsonld,
            "jsonld_invalid_count": invalid_jsonld,
            "schema_types": schema_types,
            "high_value_schema_types": high_val_hits,
            "has_canonical": bool(parser.canonical_url),
            "canonical_url": parser.canonical_url or None,
            "has_open_graph": has_og,
            "blocks_ai_meta": blocks_ai_meta,
            "noindex": noindex,
        },
        "content": {
            "title": page_title or None,
            "meta_description": parser.meta_description or None,
            "word_count": word_count,
            "text_to_html_ratio": text_to_html_ratio,
            "h1_count": len(parser.h1_list),
            "h2_count": len(parser.h2_list),
            "h3_count": len(parser.h3_list),
            "list_count": parser.list_count,
            "table_count": parser.table_count,
            "likely_js_only_shell": likely_js_shell,
        },
        "sitemap": {
            "checked": bool(sitemap_info.get("checked")),
            "found": bool(sitemap_info.get("found")),
            "url": sitemap_info.get("url"),
            "is_index": bool(sitemap_info.get("is_index")),
            "url_count": int(sitemap_info.get("url_count") or 0),
            "latest_lastmod": sitemap_info.get("latest_lastmod"),
        },
        "issues": issues,
        "generated_llms_txt": draft,
    }


def audit_single_url(
    url: str,
    *,
    generate_llms: bool = True,
    check_sitemap: bool = True,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Fetch a live website URL plus robots.txt, llms.txt, llms-full.txt & sitemap.xml."""
    with httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8"},
    ) as client:
        status, final_url, headers, html_text = _fetch_bounded(client, url, max_bytes=MAX_HTML_BYTES)
        if status >= 400:
            raise ValueError(f"HTTP {status} returned while fetching {final_url}.")

        parsed = urlparse(final_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        robots_resp = _fetch_optional_text(client, f"{origin}/robots.txt")
        robots_text = robots_resp[2] if robots_resp else None
        llms_resp = _fetch_optional_text(client, f"{origin}/llms.txt")
        llms_full_resp = _fetch_optional_text(client, f"{origin}/llms-full.txt")

        sitemap_info: dict[str, Any] = {
            "checked": check_sitemap,
            "found": False,
            "url": None,
            "is_index": False,
            "url_count": 0,
            "latest_lastmod": None,
            "sample_urls": [],
            "urls": [],
        }
        if check_sitemap:
            ai_tmp = evaluate_ai_crawlers(robots_text, path=parsed.path or "/")
            candidates = list(ai_tmp["sitemaps_in_robots"])[:2] or [f"{origin}/sitemap.xml"]
            for sm_url in candidates:
                sm_resp = _fetch_optional_text(client, sm_url)
                if sm_resp:
                    _, _, sm_body = sm_resp
                    lower_sm = sm_body.lower()
                    if _SITEMAP_LOC_RE.search(sm_body) or "<urlset" in lower_sm or "<sitemapindex" in lower_sm:
                        sitemap_info = parse_sitemap_xml(sm_body, sm_url)
                        break
            if not sitemap_info["found"]:
                sitemap_info["url"] = candidates[0]

        return analyze_page_data(
            final_url=final_url,
            http_status=status,
            headers=headers,
            html_text=html_text,
            robots_text=robots_text,
            llms_resp=llms_resp,
            llms_full_resp=llms_full_resp,
            sitemap_info=sitemap_info,
            generate_llms=generate_llms,
        )


def audit_urls(actor_input: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Audit up to 100 URLs concurrently. Returns ``(rows, errors)`` for fair Pay-per-Event billing."""
    raw_urls = [str(u).strip() for u in (actor_input.get("urls") or []) if str(u).strip()][:100]
    if not raw_urls:
        raise ValueError("Provide at least one URL in 'urls'.")

    generate_llms = bool(actor_input.get("generateLlmsTxt", True))
    check_sitemap = bool(actor_input.get("checkSitemap", True))
    timeout = float(max(5, min(int(actor_input.get("timeoutSeconds") or 15), 30)))

    def _run_one(target: str) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
        try:
            res = audit_single_url(
                target,
                generate_llms=generate_llms,
                check_sitemap=check_sitemap,
                timeout=timeout,
            )
            return res, None
        except Exception as exc:
            return None, {"url": target, "error": str(exc)}

    workers = min(5, len(raw_urls))
    if workers <= 1:
        outcomes = [_run_one(u) for u in raw_urls]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = list(pool.map(_run_one, raw_urls))

    rows: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for row, err in outcomes:
        if row is not None:
            rows.append(row)
        elif err is not None:
            errors.append(err)
    return rows, errors
