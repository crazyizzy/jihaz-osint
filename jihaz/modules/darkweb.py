"""Darkweb module: certificate transparency, Ahmia mentions and Tor-only onion fetch.

Targets may be domains, free-text keywords, or ``.onion`` hosts/URLs. A
``.onion`` target is fetched only when ``ctx.http.tor_enabled`` and
``ctx.http.tor_verified`` are both true; onion links found via Ahmia are never
fetched automatically.
"""
from __future__ import annotations

import html
import json
import re
import urllib.parse
from typing import Any

from .. import util
from .base import ModuleContext, ModuleResult, OSINTModule

CRT_URL = "https://crt.sh/?q={query}&output=json"
AHMIA_URL = "https://ahmia.fi/search/?q={query}"
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
MAX_CRT_CERTS = 25
ONION_BODY_CAP = 300_000

ONION_HOST_RE = re.compile(
    r"^(?:[a-z0-9-]{1,63}\.)*(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion$", re.IGNORECASE
)
ONION_FIND_RE = re.compile(
    r"(?<![a-z2-7])(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion(?![a-z2-7])", re.IGNORECASE
)
ONION_BASE_RE = re.compile(r"(?:^|\.)([a-z2-7]{16}|[a-z2-7]{56})\.onion$", re.IGNORECASE)
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def _parse_limit(value: Any) -> int:
    """Parse the per-source limit option, clamped to [1, MAX_LIMIT]."""
    if value is None:
        return DEFAULT_LIMIT
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return DEFAULT_LIMIT
    return max(1, min(MAX_LIMIT, number))


def _add_finding(
    res: ModuleResult,
    seen: set[tuple[str, str, str]],
    etype: str,
    value: Any,
    source: str,
    *,
    confidence: str = "medium",
    detail: str = "",
) -> None:
    """Add a finding once per (etype, value, source)."""
    text = "" if value is None else str(value).strip()
    if not text:
        return
    key = (etype, text, source)
    if key in seen:
        return
    seen.add(key)
    res.add_finding(etype, text, source, confidence=confidence, detail=detail)


def _validate_onion_host(host: str) -> str:
    """Validate and lowercase a .onion host; raise ValueError if malformed."""
    cleaned = str(host).strip().lower().rstrip(".")
    if not ONION_HOST_RE.match(cleaned):
        raise ValueError(
            f"invalid .onion host: {host!r} (v3 addresses are 56 base32 chars, legacy v2 are 16)"
        )
    return cleaned


def onion_base(host: str) -> str:
    """Return the ``<address>.onion`` part of an onion host, or ''."""
    match = ONION_BASE_RE.search(str(host).strip().lower().rstrip("."))
    return (match.group(1) + ".onion") if match else ""


def _onion_url(scheme: str, host: str, parts: Any) -> str:
    """Build an onion fetch URL from parsed parts, keeping an explicit port."""
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid port in .onion URL") from exc
    netloc = f"{host}:{port}" if port else host
    return urllib.parse.urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _clean_keyword(text: str) -> str:
    """Normalise free-text keyword input and enforce a sane length."""
    keyword = " ".join(text.split())
    if not keyword:
        raise ValueError("empty target")
    if len(keyword) > 200:
        raise ValueError("keyword target must be at most 200 characters")
    return keyword


def classify_target(target: str) -> dict[str, str]:
    """Classify operator input as ``domain``, ``keyword`` or ``onion``.

    Returns a dict with keys ``kind``, ``value`` and ``onion_url``. Raises
    ValueError for empty targets, malformed URLs and invalid .onion hosts;
    arbitrary free text that is not a URL/domain becomes a keyword.
    """
    text = util.strip_ansi(target).strip()
    if not text:
        raise ValueError("empty target")
    if "://" in text:
        try:
            parts = urllib.parse.urlsplit(text)
        except ValueError as exc:
            raise ValueError(f"invalid URL: {target!r}") from exc
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"unsupported URL scheme: {parts.scheme!r}")
        host = (parts.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise ValueError(f"URL has no host: {target!r}")
        if host.endswith(".onion"):
            host = _validate_onion_host(host)
            return {
                "kind": "onion",
                "value": host,
                "onion_url": _onion_url(scheme, host, parts),
            }
        try:
            domain = util.normalize_domain(host)
        except ValueError as exc:
            raise ValueError(f"invalid domain in URL: {host!r}") from exc
        return {"kind": "domain", "value": domain, "onion_url": ""}

    # Without a scheme, detect a .onion host first (it may carry a path/query),
    # because util.normalize_domain would accept ".onion" as an ordinary TLD.
    host_candidate = re.split(r"[/?#]", text, maxsplit=1)[0].strip().lower().rstrip(".")
    if host_candidate.endswith(".onion"):
        try:
            parts = urllib.parse.urlsplit("//" + text)
            host = (parts.hostname or "").strip().lower().rstrip(".")
        except ValueError as exc:
            raise ValueError(f"invalid .onion target: {target!r}") from exc
        if not host:
            raise ValueError(f"invalid .onion target: {target!r}")
        host = _validate_onion_host(host)
        return {"kind": "onion", "value": host, "onion_url": _onion_url("https", host, parts)}
    # Obvious free text (no dot, or containing whitespace) is a keyword; do not
    # run domain validation on it.
    if "." not in text or any(ch.isspace() for ch in text):
        return {"kind": "keyword", "value": _clean_keyword(text), "onion_url": ""}
    try:
        domain = util.normalize_domain(text)
    except ValueError:
        return {"kind": "keyword", "value": _clean_keyword(text), "onion_url": ""}
    return {"kind": "domain", "value": domain, "onion_url": ""}


def parse_crt_json(text: str) -> list[dict[str, Any]]:
    """Parse crt.sh JSON output; reject HTML, empty and error payloads."""
    stripped = str(text or "").lstrip()
    if not stripped:
        raise ValueError("empty response")
    if stripped.startswith("<"):
        raise ValueError("HTML response instead of JSON (crt.sh error page or rate limit?)")
    try:
        data = json.loads(stripped)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"invalid JSON ({exc})") from exc
    if isinstance(data, dict):
        message = data.get("error") or data.get("message") or "unexpected JSON object"
        raise ValueError(str(message)[:200])
    if not isinstance(data, list):
        raise ValueError("unexpected JSON payload type")
    return [entry for entry in data if isinstance(entry, dict)]


def clean_host(value: Any) -> str:
    """Return a lowercase hostname with leading wildcard/dot stripped, or ''."""
    host = str(value).strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    host = host.lstrip(".")
    if not host or "_" in host:
        return ""
    return host if _HOST_RE.match(host) else ""


def _in_scope(host: str, scope: str) -> bool:
    """True when ``host`` equals ``scope`` or is a subdomain of it."""
    if not scope:
        return True
    return host == scope or host.endswith("." + scope)


def extract_ct(entries: list[dict[str, Any]], *, scope: str = "") -> dict[str, Any]:
    """Extract names, wildcard names, issuers and serials from crt.sh entries."""
    names: set[str] = set()
    wildcards: set[str] = set()
    issuers: set[str] = set()
    serials: list[tuple[str, str, str]] = []
    seen_serials: set[str] = set()
    earliest = ""
    latest = ""
    for entry in entries:
        raw_names = [str(entry.get("common_name") or "")]
        raw_names.extend(str(entry.get("name_value") or "").splitlines())
        for raw in raw_names:
            name = raw.strip().lower()
            if not name:
                continue
            is_wildcard = name.startswith("*.")
            host = clean_host(name)
            if not host or not _in_scope(host, scope):
                continue
            names.add(host)
            if is_wildcard:
                wildcards.add(host)
        issuer = str(entry.get("issuer_name") or "").strip()
        if issuer:
            issuers.add(issuer[:250])
        when = str(entry.get("not_before") or "").strip()
        if when:
            earliest = when if not earliest or when < earliest else earliest
            latest = when if not latest or when > latest else latest
        serial = str(entry.get("serial_number") or "").strip()
        if serial and serial not in seen_serials:
            seen_serials.add(serial)
            serials.append((serial, issuer, when))
    return {
        "names": sorted(names),
        "wildcards": sorted(wildcards),
        "issuers": sorted(issuers),
        "serials": serials,
        "entry_count": len(entries),
        "earliest": earliest,
        "latest": latest,
    }


def find_onions(text: str) -> list[str]:
    """Return unique, lowercase .onion addresses mentioned in text."""
    out: list[str] = []
    for match in ONION_FIND_RE.finditer(str(text).lower()):
        value = match.group(0)
        if value not in out:
            out.append(value)
    return out


def parse_title(text: str) -> str:
    """Extract and clean the HTML <title> element."""
    match = re.search(r"<title[^>]*>(.*?)</title>", str(text), re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    title = re.sub(r"<[^>]+>", " ", match.group(1))
    title = html.unescape(title)
    return util.truncate(" ".join(title.split()), 200)


def extract_links(text: str, base_url: str, *, max_links: int = 200) -> tuple[list[str], int]:
    """Extract unique http(s) link targets from HTML; returns (links, total_unique)."""
    links: list[str] = []
    seen: set[str] = set()
    total = 0
    pattern = re.compile(
        r"""href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))""", re.IGNORECASE
    )
    for match in pattern.finditer(str(text)):
        href = html.unescape(match.group(1) or match.group(2) or match.group(3) or "").strip()
        if not href or href.startswith("#"):
            continue
        low = href.lower()
        if low.startswith(("javascript:", "data:", "mailto:", "tel:", "blob:", "about:")):
            continue
        try:
            absolute = urllib.parse.urljoin(base_url, href)
            parts = urllib.parse.urlsplit(absolute)
        except ValueError:
            continue
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
            continue
        if any(ch.isspace() or ord(ch) < 32 for ch in absolute):
            continue
        cleaned = urllib.parse.urlunsplit(
            (parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, "")
        )
        if cleaned in seen:
            continue
        seen.add(cleaned)
        total += 1
        if len(links) < max_links:
            links.append(cleaned)
    return links, total


class DarkWebModule(OSINTModule):
    """Certificate transparency, Ahmia mentions and Tor-gated .onion inspection."""

    key = "darkweb"
    name = "DARKWEB / CERTIFICATE TRANSPARENCY"
    description = (
        "crt.sh names for domains/keywords, Ahmia onion mentions, Tor-only .onion page "
        "title/links and clearnet pivot links"
    )
    category = "infrastructure"
    target_label = "DOMAIN / KEYWORD / .ONION"
    order = 40
    option_help = {
        "limit": (
            f"Maximum results per source (crt.sh names, Ahmia onions, .onion page links; "
            f"default {DEFAULT_LIMIT}, clamped to 1-{MAX_LIMIT})"
        ),
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Enumerate CT names, Ahmia mentions and (Tor-only) onion page data."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        try:
            info = classify_target(target)
        except ValueError as exc:
            return res.fail(str(exc))
        kind, value = info["kind"], info["value"]
        res.target = value
        res.title = f"{self.name}: {value}"
        limit = _parse_limit(opts.get("limit"))
        seen: set[tuple[str, str, str]] = set()
        raw: dict[str, Any] = {"target_kind": kind, "target": value, "limit": limit}
        target_lines = [f"Target :: {value}", f"Type :: {kind.upper()}", f"Per-source limit :: {limit}"]
        if kind == "onion":
            base = onion_base(value)
            if base and base != value:
                target_lines.append(f"Onion service address :: {base}")
            if base and len(base.split(".", 1)[0]) == 16:
                target_lines.append("Note :: 16-character (v2) onion address; Tor v2 is deprecated.")
            res.add_section("TARGET", target_lines)
            detail = f"target .onion host {value}" if base != value else "target .onion host"
            _add_finding(
                res, seen, "onion", base or value, "target validation", confidence="high", detail=detail
            )
            _add_finding(
                res, seen, "url", info["onion_url"], "target validation", confidence="high",
                detail="target .onion URL (fetch is gated on verified Tor)",
            )
        elif kind == "domain":
            res.add_section("TARGET", target_lines)
            _add_finding(res, seen, "domain", value, "target validation", confidence="high")
        else:
            target_lines.append(
                "Note :: free-text keyword search; domain validation was not applied."
            )
            res.add_section("TARGET", target_lines)

        self._certificates(ctx, info, limit, res, seen, raw)
        self._ahmia(ctx, info, limit, res, seen, raw)
        if kind == "onion":
            self._fetch_onion(ctx, info, limit, res, seen, raw)
        res.add_section("PIVOT LINKS (not fetched)", self._pivot_links(value))
        res.raw = raw
        return res

    # -- certificate transparency ---------------------------------------------
    def _certificates(
        self,
        ctx: ModuleContext,
        info: dict[str, str],
        limit: int,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> None:
        """Query crt.sh for names/serials matching a domain or keyword target."""
        section = "CERTIFICATE TRANSPARENCY (crt.sh)"
        kind, value = info["kind"], info["value"]
        if kind == "onion":
            res.add_section(
                section,
                ["Skipped: public certificate transparency is not applicable to .onion addresses."],
            )
            raw["crt"] = {"skipped": True}
            return
        if kind == "domain":
            query_text = f"%.{value}"
            scope = value
        else:
            query_text = value
            scope = ""
        query = urllib.parse.quote(query_text, safe="")
        url = CRT_URL.format(query=query)
        try:
            text = ctx.http.get(url, timeout=30.0)
            entries = parse_crt_json(text)
        except Exception as exc:  # noqa: BLE001
            res.error(f"crt.sh: {exc}")
            res.add_section(section, ["Query failed — see errors."])
            raw["crt"] = {"error": str(exc)}
            return

        ct = extract_ct(entries, scope=scope)
        names = ct["names"]
        shown = names[:limit]
        confidence = "high" if kind == "domain" else "low"
        lines = [
            f"Source :: crt.sh certificate transparency (query: {util.truncate(query_text, 120)})",
            f"Unique {'in-scope ' if scope else ''}certificate names :: {len(names)} "
            f"(showing {len(shown)})",
        ]
        if kind == "keyword":
            lines.append(
                "Keyword search spans unrelated domains in public CT logs; names are not "
                "necessarily related to the keyword's intent."
            )
        if len(names) > len(shown):
            lines.append(
                f"Truncated: showing first {len(shown)} of {len(names)} names (limit {limit})."
            )
        if ct["wildcards"]:
            lines.append("Wildcard names :: " + ", ".join(f"*.{n}" for n in ct["wildcards"][:20]))
        if shown:
            lines.extend(shown)
        else:
            lines.append("No certificate names found.")
        res.add_section(section, lines)
        for name in shown:
            detail = "certificate CN/SAN"
            if name in ct["wildcards"]:
                detail += " (wildcard stripped)"
            detail += f" from crt.sh query {util.truncate(value, 80)}"
            _add_finding(res, seen, "domain", name, "crt.sh", confidence=confidence, detail=detail)

        serials = ct["serials"]
        lines = [
            f"Certificate entries returned :: {ct['entry_count']}",
            f"Unique certificate serials :: {len(serials)}",
        ]
        if ct["issuers"]:
            lines.append(f"Issuers ({len(ct['issuers'])}) :: " + "; ".join(ct["issuers"][:10]))
        if ct["earliest"]:
            lines.append(f"Earliest certificate not_before :: {ct['earliest']}")
        if ct["latest"]:
            lines.append(f"Latest certificate not_before :: {ct['latest']}")
        cert_findings = serials[:MAX_CRT_CERTS]
        if len(serials) > len(cert_findings):
            lines.append(
                f"Certificate-serial findings capped at {MAX_CRT_CERTS} "
                f"({len(serials) - len(cert_findings)} more unique serials not emitted)."
            )
        res.add_section("CERTIFICATES (crt.sh)", lines)
        for serial, issuer, when in cert_findings:
            parts: list[str] = []
            if issuer:
                parts.append(f"issuer={issuer}")
            if when:
                parts.append(f"not_before={when}")
            _add_finding(
                res, seen, "cert", serial, "crt.sh", confidence=confidence,
                detail="; ".join(parts),
            )
        raw["crt"] = {
            "names": shown,
            "names_total": len(names),
            "wildcards": ct["wildcards"],
            "entry_count": ct["entry_count"],
            "serial_total": len(serials),
            "earliest": ct["earliest"],
            "latest": ct["latest"],
        }

    # -- Ahmia mention extraction ---------------------------------------------
    def _ahmia(
        self,
        ctx: ModuleContext,
        info: dict[str, str],
        limit: int,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> None:
        """Search Ahmia and extract .onion mentions without fetching them."""
        section = "AHMIA SEARCH (clearnet index)"
        query = urllib.parse.quote(info["value"], safe="")
        url = AHMIA_URL.format(query=query)
        try:
            text = ctx.http.get(url, timeout=20.0, headers={"Accept": "text/html"})
        except Exception as exc:  # noqa: BLE001
            status = getattr(exc, "status", None)
            if status == 429:
                res.error("Ahmia: rate limited (HTTP 429); retry later")
            else:
                res.error(f"Ahmia: {exc}")
            res.add_section(
                section, ["Search failed — see errors. Ahmia may rate-limit automated queries."]
            )
            raw["ahmia"] = {"error": str(exc)}
            return

        found = find_onions(text)
        shown = found[:limit]
        lines = [
            "Source :: ahmia.fi search (clearnet index of .onion sites; results are not fetched)"
        ]
        if info["kind"] == "onion":
            lines.append(
                f"Note :: searched for the target .onion host ({util.truncate(info['value'], 100)}); "
                "Ahmia may rate-limit automated queries."
            )
        else:
            lines.append(
                "Note :: Ahmia may rate-limit automated queries; an empty result is not conclusive."
            )
        if not shown:
            lines.append("No .onion mentions found on the search results page.")
        else:
            lines.append(f"Unique .onion mentions found :: {len(found)} (showing {len(shown)})")
            if len(found) > len(shown):
                lines.append(
                    f"Truncated: showing {len(shown)} of {len(found)} unique .onion mentions "
                    f"(limit {limit})."
                )
            lines.extend(shown)
        res.add_section(section, lines)
        for onion in shown:
            _add_finding(
                res, seen, "onion", onion, "Ahmia search", confidence="medium",
                detail="mention on Ahmia search results page (not fetched)",
            )
        raw["ahmia"] = {"found": len(found), "shown": len(shown), "url": url}

    # -- Tor-gated onion page fetch -------------------------------------------
    def _fetch_onion(
        self,
        ctx: ModuleContext,
        info: dict[str, str],
        limit: int,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> None:
        """Fetch only the target .onion page under verified Tor; parse title/links."""
        section = "ONION PAGE (Tor only)"
        url = info["onion_url"]
        http = ctx.http
        tor_enabled = bool(getattr(http, "tor_enabled", False))
        tor_verified = bool(getattr(http, "tor_verified", False))
        if not (tor_enabled and tor_verified):
            res.add_section(
                section,
                [
                    "Skipped: target is an .onion address and Tor is not enabled and verified. "
                    "No clearnet request was made."
                ],
            )
            raw["onion_fetch"] = {"status": "skipped", "url": url}
            return
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not host.endswith(".onion"):
            res.add_section(section, ["Skipped: refusing to fetch a non-.onion URL."])
            raw["onion_fetch"] = {"status": "skipped", "url": url}
            return
        try:
            configured = float(getattr(ctx.config, "timeout", 10.0) or 10.0)
        except (TypeError, ValueError):
            configured = 10.0
        timeout = max(3.0, min(configured, 12.0))
        try:
            text = http.get(
                url, timeout=timeout, headers={"Accept": "text/html,application/xhtml+xml"}
            )
        except Exception as exc:  # noqa: BLE001
            res.error(f"Onion fetch: {exc}")
            res.add_section(section, ["Fetch via Tor failed — see errors."])
            raw["onion_fetch"] = {"status": "error", "url": url, "error": str(exc)}
            return

        truncated = len(text) > ONION_BODY_CAP
        if truncated:
            text = text[:ONION_BODY_CAP]
        title = parse_title(text)
        links, total_links = extract_links(text, url, max_links=limit)
        lines = [f"Fetched via verified Tor :: {url}"]
        size_line = f"Response size :: {len(text)} chars"
        if truncated:
            size_line += f" (truncated to {ONION_BODY_CAP} chars for parsing)"
        lines.append(size_line)
        lines.append("Title :: " + (title or "(no title found)"))
        if links:
            lines.append(f"Links found :: {total_links} (showing {len(links)})")
            if total_links > len(links):
                lines.append(
                    f"Truncated: showing {len(links)} of {total_links} unique links "
                    f"(limit {limit})."
                )
            lines.extend(links)
        else:
            lines.append("Links :: (none found)")
        res.add_section(section, lines)

        for link in links:
            link_host = (urllib.parse.urlsplit(link).hostname or "").lower()
            _add_finding(
                res, seen, "url", link, "onion page", confidence="medium",
                detail=f"link found on {util.truncate(url, 120)}",
            )
            base = onion_base(link_host)
            if base:
                _add_finding(
                    res, seen, "onion", base, "onion page", confidence="medium",
                    detail=f".onion link on page (host {link_host})",
                )
            elif link_host:
                try:
                    clean = util.normalize_domain(link_host)
                except ValueError:
                    clean = ""
                if clean:
                    _add_finding(
                        res, seen, "domain", clean, "onion page", confidence="low",
                        detail="clearnet link host found on an .onion page (not fetched)",
                    )
        raw["onion_fetch"] = {
            "status": "ok",
            "url": url,
            "title": title,
            "links_total": total_links,
            "links_shown": len(links),
        }

    def _pivot_links(self, value: str) -> list[str]:
        """Return clearnet pivot links (not fetched) for manual investigation."""
        query = urllib.parse.quote(value, safe="")
        return [
            "Links only — these directories are not fetched by this module.",
            f"Ahmia search :: {AHMIA_URL.format(query=query)}",
            "Dark.fail onion directory :: https://dark.fail/",
            "Tor Project — Onion Services documentation :: "
            "https://community.torproject.org/onion-services/",
        ]


MODULE = DarkWebModule()
