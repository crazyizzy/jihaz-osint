"""Search-engine dork generator (Google, Bing, DuckDuckGo, Brave, Startpage).

Generates queries and encoded search URLs only. It never queries a search
engine or fetches results, so it is passive and instant.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote_plus, urlsplit

from ..util import normalize_domain, normalize_email, normalize_username, parse_ip, strip_ansi
from .base import ModuleContext, ModuleResult, OSINTModule

_ENGINES: dict[str, tuple[str, str]] = {
    "google": ("Google", "https://www.google.com/search?q="),
    "bing": ("Bing", "https://www.bing.com/search?q="),
    "duckduckgo": ("DuckDuckGo", "https://duckduckgo.com/?q="),
    "brave": ("Brave", "https://search.brave.com/search?q="),
    "startpage": ("Startpage", "https://www.startpage.com/sp/search?query="),
}


def _clean_term(text: str) -> str:
    return re.sub(r'["<>]+', " ", text).strip()


def _classify(raw: str) -> tuple[str, str, str]:
    """Return (kind, value, extra) where extra is host/path info for URLs."""
    text = strip_ansi(raw).strip()
    if not text:
        return "", "", ""
    if text.lower().startswith(("http://", "https://")):
        parts = urlsplit(text)
        host = (parts.hostname or "").lower().rstrip(".")
        path = parts.path.strip("/")
        return "url", text, host + ("/" + path if path else "")
    try:
        return "email", normalize_email(text), ""
    except ValueError:
        pass
    try:
        ip = parse_ip(text)
        return ("ipv6" if ip.version == 6 else "ip"), str(ip), ""
    except ValueError:
        pass
    try:
        domain = normalize_domain(text)
        return "domain", domain, ""
    except ValueError:
        pass
    if text.startswith("@"):
        try:
            return "username", normalize_username(text), ""
        except ValueError:
            pass
    return "keyword", _clean_term(text), ""


def _queries(kind: str, value: str, extra: str) -> list[tuple[str, str]]:
    if kind == "domain":
        d = value
        return [
            ("site-index", f"site:{d}"),
            ("subdomains", f"site:*.{d} -site:www.{d}"),
            ("documents", f"site:{d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx OR filetype:csv)"),
            ("sensitive-files", f"site:{d} (filetype:env OR filetype:bak OR filetype:sql OR filetype:old OR filetype:zip OR filetype:tar.gz)"),
            ("login-panels", f"site:{d} (inurl:admin OR inurl:login OR inurl:dashboard OR inurl:portal OR inurl:phpmyadmin)"),
            ("directory-listings", f'site:{d} intitle:"index of"'),
            ("secrets", f'site:{d} ("api_key" OR "apikey" OR "secret" OR "token" OR "password")'),
            ("config-files", f"site:{d} (inurl:.env OR inurl:config.json OR inurl:wp-config.php)"),
            ("email-patterns", f'"@{d}" (filetype:pdf OR filetype:xlsx OR filetype:csv OR filetype:docx)'),
            ("code-leaks", f'site:github.com "{d}" ("password" OR "token" OR ".env")'),
            ("paste-sites", f'"{d}" (site:pastebin.com OR site:gist.github.com OR site:rentry.co)'),
        ]
    if kind == "email":
        local, domain = value.split("@", 1)
        return [
            ("exact", f'"{value}"'),
            ("local+domain", f'"{local}" "{domain}"'),
            ("domain-mentions", f'"@{domain}" (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)'),
            ("paste-sites", f'"{value}" (site:pastebin.com OR site:gist.github.com OR site:rentry.co)'),
            ("code-search", f'site:github.com "{value}"'),
            ("social", f'"{value}" (site:facebook.com OR site:linkedin.com OR site:instagram.com OR site:x.com)'),
            ("leaks", f'"{value}" ("password" OR "breach" OR "leak" OR "dump")'),
        ]
    if kind in ("ip", "ipv6"):
        return [
            ("exact", f'"{value}"'),
            ("services", f'"{value}" (inurl:login OR inurl:admin OR inurl:phpmyadmin OR inurl:webmail)'),
            ("exposed-ports", f'"{value}" (port OR ssh OR ftp OR smb OR rdp)'),
            ("mentions", f'"{value}" ("password" OR "token" OR "api_key" OR "secret")'),
            ("certs", f'site:crt.sh "{value}"'),
        ]
    if kind == "username":
        u = value.lstrip("@")
        return [
            ("exact", f'"{u}"'),
            ("mention", f'"@{u}"'),
            ("platforms", f'"{u}" (site:github.com OR site:gitlab.com OR site:instagram.com OR site:tiktok.com OR site:x.com OR site:reddit.com OR site:t.me)'),
            ("telegram", f"site:t.me/{u}"),
            ("profile-pages", f'"{u}" (inurl:profile OR inurl:user OR inurl:u/)'),
            ("code", f'site:github.com "{u}"'),
            ("paste-sites", f'"{u}" (site:pastebin.com OR site:gist.github.com)'),
        ]
    if kind == "url":
        host, _, rest = extra.partition("/")
        qs = [
            ("exact", f'"{value}"'),
            ("domain-index", f"site:{host}"),
            ("references", f'"{value}" -site:{host}'),
        ]
        if rest:
            qs.append(("path", f"site:{host} inurl:{rest.split('?', 1)[0]}"))
        qs.append(("archived", f'site:web.archive.org "{value}"'))
        return qs
    k = value
    return [
        ("exact", f'"{k}"'),
        ("documents", f'"{k}" (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)'),
        ("paste-sites", f'"{k}" (site:pastebin.com OR site:gist.github.com OR site:rentry.co)'),
        ("directory-listings", f'intitle:"{k}" (index of OR directory)'),
        ("leaks", f'"{k}" ("password" OR "api_key" OR "token" OR "secret")'),
        ("social", f'"{k}" (site:github.com OR site:reddit.com OR site:x.com)'),
    ]


class DorksModule(OSINTModule):
    """Generate contextual search-engine dorks without querying search engines."""

    key = "dorks"
    name = "GOOGLE DORKS"
    description = "Generate contextual Google/Bing/DuckDuckGo dork queries and encoded search links (no requests sent)."
    category = "specialized"
    target_label = "DOMAIN / EMAIL / USERNAME / IP / URL / KEYWORD"
    order = 50
    option_help = {
        "engines": "Comma-separated engines: google,bing,duckduckgo,brave,startpage (default: google,bing,duckduckgo).",
        "max_queries": "Maximum dork queries to generate, 1-40 (default: 20).",
        "include_links": "Include encoded search links (true/false, default: true).",
    }

    def run(self, ctx: ModuleContext, target: str, options: dict[str, Any] | None = None) -> ModuleResult:
        raw = strip_ansi(target).strip()
        res = self.result(raw)
        if not raw:
            return res.fail("Provide a domain, email, username, IP, URL or keyword for dork generation.")
        kind, value, extra = _classify(raw)
        if kind == "":
            return res.fail("Could not classify the dork target.")
        opts = options if isinstance(options, dict) else {}
        try:
            max_queries = max(1, min(40, int(str(opts.get("max_queries", "20")).strip() or "20")))
        except ValueError:
            max_queries = 20
        include_links = str(opts.get("include_links", "true")).strip().lower() not in {"0", "false", "no", "off"}
        engine_names = [e.strip().lower() for e in str(opts.get("engines", "google,bing,duckduckgo")).split(",") if e.strip()]
        engines = [e for e in engine_names if e in _ENGINES] or ["google", "bing", "duckduckgo"]

        queries = [(label, q) for label, q in _queries(kind, value, extra) if q][:max_queries]
        seen: set[str] = set()
        deduped: list[tuple[str, str]] = []
        for label, q in queries:
            if q not in seen:
                seen.add(q)
                deduped.append((label, q))
        queries = deduped

        res.add_section("TARGET", [f"Type : {kind}", f"Value: {value}", f"Note : Queries below are generated only; no search engine was queried."])
        res.add_section("DORKS (queries)", [f"- [{label}] {q}" for label, q in queries])
        if include_links:
            link_lines: list[str] = []
            for engine in engines:
                name, base = _ENGINES[engine]
                for label, q in queries:
                    link_lines.append(f"{name} | {label} | {base}{quote_plus(q)}")
            res.add_section("SEARCH LINKS (not fetched)", link_lines)
        res.add_section(
            "NOTES",
            [
                "Use only within authorized scope; do not open untrusted results outside a sandbox/browser profile.",
                "Google may rate-limit or challenge automated queries; these links are for manual review.",
                "Check local law and target scope before using any dork to access data.",
            ],
        )
        finding_type = kind if kind in {"domain", "email", "username", "ip", "ipv6", "url"} else "note"
        if kind == "ip":
            finding_type = "ip"
        res.add_finding(finding_type, value, "Dorks generator", confidence="high", detail=f"target classified as {kind}")
        return res


MODULE = DorksModule()
