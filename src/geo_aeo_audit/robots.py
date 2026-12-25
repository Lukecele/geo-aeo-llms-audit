"""RFC 9309-style robots.txt parser specialized for AI search & training crawlers."""

from __future__ import annotations

import re
from typing import Any

AI_SEARCH_BOTS: tuple[str, ...] = (
    "OAI-SearchBot",
    "ChatGPT-User",
    "PerplexityBot",
    "Claude-SearchBot",
)

AI_TRAINING_BOTS: tuple[str, ...] = (
    "GPTBot",
    "ClaudeBot",
    "Google-Extended",
    "Applebot-Extended",
    "CCBot",
    "Meta-ExternalAgent",
    "Amazonbot",
    "Bytespider",
)

ALL_AI_BOTS: tuple[str, ...] = AI_SEARCH_BOTS + AI_TRAINING_BOTS


def _rule_matches(pattern: str, path: str) -> bool:
    """Match a robots.txt path pattern supporting '*' wildcards and '$' end anchor."""
    if pattern == "":
        return False
    end_anchor = pattern.endswith("$")
    core = pattern[:-1] if end_anchor else pattern
    parts = [re.escape(p) for p in core.split("*")]
    regex = "^" + ".*".join(parts) + ("$" if end_anchor else "")
    return re.match(regex, path) is not None


def parse_robots_txt(raw_text: str) -> tuple[dict[str, list[tuple[str, str]]], list[str]]:
    """Parse robots.txt into {ua_lower: [(directive, pattern), ...]} and sitemap URLs."""
    groups: dict[str, list[tuple[str, str]]] = {}
    sitemaps: list[str] = []
    current_agents: list[str] = []
    seen_rule_in_group = False

    for raw_line in (raw_text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if key == "sitemap" and val:
            if val not in sitemaps:
                sitemaps.append(val)
            continue
        if key == "user-agent":
            ua = val.lower()
            if seen_rule_in_group:
                current_agents = []
                seen_rule_in_group = False
            if ua and ua not in current_agents:
                current_agents.append(ua)
                groups.setdefault(ua, [])
            continue
        if key in {"allow", "disallow"} and current_agents:
            seen_rule_in_group = True
            for ua in current_agents:
                groups.setdefault(ua, []).append((key, val))

    return groups, sitemaps


def is_bot_allowed(groups: dict[str, list[tuple[str, str]]], bot_name: str, path: str = "/") -> str:
    """Return 'allowed' or 'blocked' for a given bot on path per RFC 9309 specificity."""
    bot_key = bot_name.lower()
    if bot_key in groups:
        rules = groups[bot_key]
    elif "*" in groups:
        rules = groups["*"]
    else:
        return "allowed"

    best_len = -1
    best_directive = "allow"
    for directive, pattern in rules:
        if pattern == "":
            # Empty Disallow means allow all (no-op disallow)
            continue
        if _rule_matches(pattern, path):
            plen = len(pattern)
            if plen > best_len or (plen == best_len and directive == "allow"):
                best_len = plen
                best_directive = directive
    return "blocked" if best_directive == "disallow" else "allowed"


def evaluate_ai_crawlers(robots_text: str | None, *, path: str = "/") -> dict[str, Any]:
    """Evaluate robots.txt policy for 12 major AI search & training crawlers."""
    found = robots_text is not None
    groups, sitemaps = parse_robots_txt(robots_text or "")
    bots: dict[str, str] = {}
    for bot in ALL_AI_BOTS:
        bots[bot] = is_bot_allowed(groups, bot, path or "/")

    search_allowed = sum(1 for b in AI_SEARCH_BOTS if bots[b] == "allowed")
    training_allowed = sum(1 for b in AI_TRAINING_BOTS if bots[b] == "allowed")
    blocked_search = [b for b in AI_SEARCH_BOTS if bots[b] == "blocked"]
    blocked_training = [b for b in AI_TRAINING_BOTS if bots[b] == "blocked"]

    return {
        "robots_txt_found": found,
        "search_bots_allowed": search_allowed,
        "search_bots_total": len(AI_SEARCH_BOTS),
        "training_bots_allowed": training_allowed,
        "training_bots_total": len(AI_TRAINING_BOTS),
        "blocked_search_bots": blocked_search,
        "blocked_training_bots": blocked_training,
        "bots": bots,
        "sitemaps_in_robots": sitemaps,
    }
