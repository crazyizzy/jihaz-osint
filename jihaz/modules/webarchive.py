"""Web archive module: Wayback CDX, Common Crawl, urlscan.io and dork pivots.

Archived URLs and scan records are public data. Search-engine dork links are
generated for the operator to click; this module never queries search engines
and never fetches archived pages.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

from .. import util
from .base import ModuleContext, ModuleResult, OSINTModule

WAYBACK_URL = (
    "https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json"
    "&fl=timestamp,original,statuscode,mimetype&collapse=urlkey"
    "&filter=statuscode:200&limit={limit}"
)
COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"
URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/?q={query}&size=100"
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
DORK_EXTENSIONS = ("env", "bak", "sql", "old", "zip", "git")
SEARCH_ENGINES = (
    ("Google", "https://www.google.com/search?q={query}"),
    ("Bing", "https://www.bing.com/search?q={query}"),
    ("DuckDuckGo", "https://duckduckgo.com/?q={query}"),
)


def _parse_limit(value: Any) -> int:
    """Parse the per-source row limit option, clamped to [1, MAX_LIMIT]."""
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


def format_cdx_timestamp(value: Any) -> str:
    """Format a CDX 14-digit (or 8-digit) UTC timestamp for display."""
    text = str(value or "").strip()
    if len(text) >= 14 and text[:14].isdigit():
        return (
            f"{text[0:4]}-{text[4:6]}-{text[6:8]} "
            f"{text[8:10]}:{text[10:12]}:{text[12:14]} UTC"
        )
    if len(text) == 8 and text.isdigit():
        return f"{text[0:4]}-{text[4:6]}-{text[6:8]}"
    return text


def build_wayback_url(domain: str, limit: int) -> str:
    """Build the Wayback CDX query URL (the domain is URL-encoded)."""
    return WAYBACK_URL.format(domain=urllib.parse.quote(domain), limit=int(limit))


def build_cc_url(cdx_api: str, domain: str, limit: int) -> str:
    """Append the Common Crawl index query to a validated cdx-api URL."""
    separator = "&" if "?" in cdx_api else "?"
    return f"{cdx_api}{separator}url={urllib.parse.quote(domain)}/*&output=json&limit={int(limit)}"


def build_urlscan_url(domain: str) -> str:
    """Build the urlscan.io search URL with a properly encoded query."""
    query = urllib.parse.quote(f"domain:{domain}", safe="")
    return URLSCAN_SEARCH_URL.format(query=query)


def select_latest_crawl(entries: Any) -> tuple[str, str]:
    """Pick the newest Common Crawl index URL from collinfo entries.

    Returns ``(crawl_id, cdx_api_url)``. Only HTTPS Common Crawl hosts are
    accepted so an unexpected payload cannot redirect requests elsewhere.
    """
    if not isinstance(entries, list):
        raise ValueError("unexpected collinfo payload")
    candidates: list[tuple[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cdx_api = str(entry.get("cdx-api") or "").strip()
        crawl_id = str(entry.get("id") or "").strip()
        if not cdx_api:
            continue
        try:
            parts = urllib.parse.urlsplit(cdx_api)
        except ValueError:
            continue
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or parts.username or parts.password:
            continue
        if host != "commoncrawl.org" and not host.endswith(".commoncrawl.org"):
            continue
        candidates.append((crawl_id, cdx_api))
    if not candidates:
        raise ValueError("no usable cdx-api URL in collinfo response")
    dated = [item for item in candidates if re.fullmatch(r"CC-MAIN-\d{4}-\d{2}", item[0])]
    if dated and len(dated) == len(candidates):
        return max(dated, key=lambda item: item[0])
    return candidates[0]


def parse_cdx_rows(text: str) -> list[dict[str, str]]:
    """Parse Wayback CDX JSON rows into common record dicts.

    The first row is treated as a header when it contains ``original``;
    otherwise the column order from the ``fl`` parameter is assumed.
    """
    stripped = str(text or "").strip()
    if not stripped:
        return []
    if stripped.startswith("<"):
        raise ValueError("HTML response instead of CDX JSON")
    try:
        data = json.loads(stripped)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"invalid CDX JSON ({exc})") from exc
    if isinstance(data, dict):
        message = data.get("error") or data.get("message") or "unexpected JSON object"
        raise ValueError(str(message)[:200])
    if not isinstance(data, list):
        raise ValueError("unexpected CDX payload type")
    if not data:
        return []
    header: list[str] = []
    rows = data
    if isinstance(data[0], list) and any(str(cell).lower() == "original" for cell in data[0]):
        header = [str(cell).lower() for cell in data[0]]
        rows = data[1:]
    if not header:
        header = ["timestamp", "original", "statuscode", "mimetype"]
    out: list[dict[str, str]] = []
    for row in rows:
        if isinstance(row, dict):
            original = str(row.get("original") or row.get("url") or "").strip()
            if not original:
                continue
            out.append(
                {
                    "url": original,
                    "timestamp": str(row.get("timestamp") or ""),
                    "status": str(row.get("statuscode") or row.get("status") or ""),
                    "mime": str(row.get("mimetype") or row.get("mime") or ""),
                    "digest": str(row.get("digest") or ""),
                }
            )
            continue
        if not isinstance(row, list):
            continue
        values = {header[i]: row[i] for i in range(min(len(header), len(row)))}
        original = str(values.get("original") or "").strip()
        if not original:
            continue
        out.append(
            {
                "url": original,
                "timestamp": str(values.get("timestamp") or ""),
                "status": str(values.get("statuscode") or ""),
                "mime": str(values.get("mimetype") or ""),
                "digest": str(values.get("digest") or ""),
            }
        )
    return out


def parse_commoncrawl(text: str) -> list[dict[str, str]]:
    """Parse Common Crawl index output (ndjson lines or a single JSON blob)."""
    stripped = str(text or "").strip()
    if not stripped:
        return []
    if stripped.startswith("<"):
        raise ValueError("HTML response instead of Common Crawl JSON")
    items: list[Any] = []
    if stripped[0] in "[{":
        try:
            data = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            data = None
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            if data.get("error"):
                raise ValueError(str(data["error"])[:200])
            items = [data]
    if not items:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(item, dict) and item.get("url") and not item.get("error"):
                items.append(item)
        if not items:
            raise ValueError("no valid Common Crawl records in response")
    out: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict) or item.get("error"):
            continue
        url_value = str(item.get("url") or "").strip()
        if not url_value:
            continue
        out.append(
            {
                "url": url_value,
                "timestamp": str(item.get("timestamp") or ""),
                "status": str(item.get("status") or ""),
                "mime": str(item.get("mime") or item.get("mime-detected") or ""),
                "digest": str(item.get("digest") or ""),
            }
        )
    return out


def dedupe_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """Keep the first record per URL."""
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for row in rows:
        url_value = str(row.get("url") or "")
        if not url_value or url_value in seen:
            continue
        seen.add(url_value)
        out.append(row)
    return out


def extract_hashes(*mappings: Any) -> list[tuple[str, str]]:
    """Collect hash-like fields from urlscan.io result objects."""
    out: list[tuple[str, str]] = []
    for mapping in mappings:
        if not isinstance(mapping, dict):
            continue
        for key in ("hash", "sha256", "sha1", "md5", "sha-256"):
            value = mapping.get(key)
            if isinstance(value, str) and value.strip():
                pair = (key, value.strip())
                if pair not in out:
                    out.append(pair)
    return out


def parse_urlscan(data: Any) -> dict[str, Any]:
    """Normalise a urlscan.io search API response."""
    if not isinstance(data, dict):
        raise ValueError("unexpected urlscan.io response")
    results = data.get("results", [])
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ValueError("unexpected urlscan.io results type")
    records: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        task = result.get("task") if isinstance(result.get("task"), dict) else {}
        page = result.get("page") if isinstance(result.get("page"), dict) else {}
        uuid = str(task.get("uuid") or result.get("_id") or "").strip()
        result_url = ""
        given_result = str(result.get("result") or "").strip()
        if given_result.startswith("https://urlscan.io/"):
            result_url = given_result
        elif uuid:
            result_url = f"https://urlscan.io/result/{uuid}/"
        records.append(
            {
                "uuid": uuid,
                "url": str(page.get("url") or task.get("url") or "").strip(),
                "task_url": str(task.get("url") or "").strip(),
                "result_url": result_url,
                "time": str(task.get("time") or "").strip(),
                "domain": str(page.get("domain") or "").strip().lower().rstrip("."),
                "ip": str(page.get("ip") or "").strip(),
                "asn": str(page.get("asn") or "").strip(),
                "country": str(page.get("country") or "").strip(),
                "server": str(page.get("server") or "").strip(),
                "status": str(page.get("status") or "").strip(),
                "mime": str(page.get("mime_type") or "").strip(),
                "title": str(page.get("title") or "").strip(),
                "hashes": extract_hashes(result, page, task),
            }
        )
    total = data.get("total")
    if not isinstance(total, int):
        total = len(records)
    return {"records": records, "total": total, "has_more": bool(data.get("has_more"))}


def host_from_url(value: str) -> str:
    """Return a lowercase hostname for an http(s) URL, else ''."""
    text = str(value).strip()
    if not text or any(ch.isspace() for ch in text):
        return ""
    try:
        parts = urllib.parse.urlsplit(text)
        if parts.scheme.lower() not in {"http", "https"}:
            return ""
        host = (parts.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""
    return host


def _ip_literal(host: str) -> tuple[str, str]:
    """Return (etype, canonical IP) for an IP literal host, else ('', '')."""
    try:
        ip = util.parse_ip(host)
    except ValueError:
        return "", ""
    return ("ipv6" if ip.version == 6 else "ip"), str(ip)


def _url_findings(
    res: ModuleResult,
    seen: set[tuple[str, str, str]],
    url: str,
    domain: str,
    source: str,
    *,
    confidence: str = "medium",
) -> None:
    """Emit url/host/subdomain/ip findings for a discovered URL."""
    host = host_from_url(url)
    if not host:
        return
    _add_finding(
        res, seen, "url", url, source, confidence=confidence, detail="archived/search result URL"
    )
    etype, ip_text = _ip_literal(host)
    if etype:
        _add_finding(
            res, seen, etype, ip_text, source, confidence=confidence,
            detail=f"IP host found in URL: {util.truncate(url, 160)}",
        )
        return
    if host == domain:
        _add_finding(
            res, seen, "domain", host, source, confidence=confidence,
            detail="target domain found in URL",
        )
    elif host.endswith("." + domain):
        _add_finding(
            res, seen, "subdomain", host, source, confidence=confidence,
            detail=f"subdomain found in URL: {util.truncate(url, 160)}",
        )
    else:
        _add_finding(
            res, seen, "host", host, source, confidence=confidence,
            detail=f"external host found in URL: {util.truncate(url, 160)}",
        )


def dork_links(domain: str) -> list[str]:
    """Build search-engine dork links for sensitive extensions (never fetched)."""
    lines = ["Search-engine dork links only — this module does not query search engines."]
    for ext in DORK_EXTENSIONS:
        encoded = urllib.parse.quote(f"site:{domain} ext:{ext}", safe="")
        for engine, template in SEARCH_ENGINES:
            lines.append(f"{engine} ext:{ext} :: {template.format(query=encoded)}")
    return lines


class WebArchiveModule(OSINTModule):
    """Archive and historical-URL discovery from public web archives."""

    key = "webarchive"
    name = "WEB ARCHIVE"
    description = (
        "Wayback Machine, Common Crawl and urlscan.io URL history with earliest/latest "
        "timeline highlights and search-engine dork pivots"
    )
    category = "infrastructure"
    target_label = "DOMAIN"
    order = 30
    option_help = {
        "limit": (
            f"Maximum rows per archive/search source (default {DEFAULT_LIMIT}, "
            f"clamped to 1-{MAX_LIMIT})"
        ),
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Collect archived/scan URLs for a domain and derive pivot links."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        try:
            domain = util.normalize_domain(target)
        except ValueError as exc:
            return res.fail(str(exc))
        res.target = domain
        res.title = f"{self.name}: {domain}"
        limit = _parse_limit(opts.get("limit"))
        seen: set[tuple[str, str, str]] = set()
        raw: dict[str, Any] = {"domain": domain, "limit": limit}
        _add_finding(res, seen, "domain", domain, "target validation", confidence="high")
        res.add_section("TARGET", [f"Domain :: {domain}", f"Per-source limit :: {limit}"])

        wayback = self._wayback(ctx, domain, limit, res, seen, raw)
        commoncrawl = self._commoncrawl(ctx, domain, limit, res, seen, raw)
        urlscan = self._urlscan(ctx, domain, limit, res, seen, raw)
        res.add_section("SEARCH DORK LINKS (not fetched)", dork_links(domain))

        timeline: list[str] = ["Earliest/latest timestamps as reported by each source:"]
        if wayback.get("urls"):
            timeline.append(
                "Wayback Machine :: earliest "
                f"{format_cdx_timestamp(wayback.get('earliest'))}; latest "
                f"{format_cdx_timestamp(wayback.get('latest'))}"
            )
        if commoncrawl.get("urls"):
            timeline.append(
                "Common Crawl :: earliest "
                f"{format_cdx_timestamp(commoncrawl.get('earliest'))}; latest "
                f"{format_cdx_timestamp(commoncrawl.get('latest'))}"
            )
        if urlscan.get("times"):
            times = sorted(str(t) for t in urlscan["times"] if t)
            if times:
                timeline.append(f"urlscan.io :: scans from {times[0]} to {times[-1]}")
        unique_urls: set[str] = set()
        for source_data in (wayback, commoncrawl, urlscan):
            unique_urls.update(source_data.get("urls", []))
        timeline.append(f"Unique URLs collected across sources :: {len(unique_urls)}")
        res.add_section("TIMELINE HIGHLIGHTS", timeline)
        res.raw = raw
        return res

    # -- Wayback Machine ------------------------------------------------------
    def _wayback(
        self,
        ctx: ModuleContext,
        domain: str,
        limit: int,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        """Collect Wayback CDX rows and emit findings plus timeline data."""
        url = build_wayback_url(domain, limit)
        try:
            text = ctx.http.get(url, timeout=25.0)
            rows = dedupe_rows(parse_cdx_rows(text))
        except Exception as exc:  # noqa: BLE001
            res.error(f"Wayback CDX: {exc}")
            res.add_section("WAYBACK MACHINE", ["Lookup failed — see errors."])
            raw["wayback"] = {"error": str(exc)}
            return {}
        returned = len(rows)
        shown = rows[:limit]
        stamps = [row["timestamp"] for row in shown if row.get("timestamp")]
        lines = ["Source :: Wayback Machine CDX API (public HTTPS; status-200 captures only)"]
        if not shown:
            lines.append("No archived URLs returned for this domain.")
        else:
            lines.append(f"Unique archived URLs returned :: {returned} (showing {len(shown)})")
            if returned > len(shown):
                lines.append(f"Truncated: showing {len(shown)} of {returned} rows (limit {limit}).")
            elif returned >= limit:
                lines.append(
                    f"Returned row count equals the limit ({limit}); more captures may exist."
                )
            if stamps:
                lines.append(f"Earliest capture in result :: {format_cdx_timestamp(min(stamps))}")
                lines.append(f"Latest capture in result :: {format_cdx_timestamp(max(stamps))}")
            for row in shown:
                stamp = format_cdx_timestamp(row.get("timestamp"))
                lines.append(
                    f"{stamp} [{row.get('status', '')}] {row.get('mime', '')} "
                    f"{util.truncate(row['url'], 300)}"
                )
        res.add_section("WAYBACK MACHINE", lines)

        source = "Wayback Machine"
        for row in shown:
            _url_findings(res, seen, row["url"], domain, source, confidence="high")
            digest = row.get("digest", "")
            if digest:
                _add_finding(
                    res, seen, "hash", digest, source, confidence="medium",
                    detail=f"content digest from CDX record for {util.truncate(row['url'], 160)}",
                )
        raw["wayback"] = {
            "count": len(shown),
            "returned": returned,
            "earliest": min(stamps) if stamps else "",
            "latest": max(stamps) if stamps else "",
        }
        return {
            "count": len(shown),
            "urls": [row["url"] for row in shown],
            "earliest": min(stamps) if stamps else "",
            "latest": max(stamps) if stamps else "",
        }

    # -- Common Crawl ---------------------------------------------------------
    def _commoncrawl(
        self,
        ctx: ModuleContext,
        domain: str,
        limit: int,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        """Select the latest Common Crawl index, query it and emit findings."""
        section = "COMMON CRAWL"
        try:
            listing = ctx.http.get_json(COLLINFO_URL, timeout=20.0)
            crawl_id, cdx_api = select_latest_crawl(listing)
        except Exception as exc:  # noqa: BLE001
            res.error(f"Common Crawl collinfo: {exc}")
            res.add_section(section, ["Index discovery failed — see errors."])
            raw["commoncrawl"] = {"error": str(exc)}
            return {}
        url = build_cc_url(cdx_api, domain, limit)
        try:
            text = ctx.http.get(url, timeout=25.0)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status", None) == 404:
                res.add_section(section, [f"No captures found for this domain in {crawl_id} (HTTP 404)."])
                raw["commoncrawl"] = {"index": crawl_id, "status": 404}
                return {}
            res.error(f"Common Crawl index: {exc}")
            res.add_section(section, ["Lookup failed — see errors."])
            raw["commoncrawl"] = {"index": crawl_id, "error": str(exc)}
            return {}
        try:
            rows = dedupe_rows(parse_commoncrawl(text))
        except ValueError as exc:
            res.error(f"Common Crawl index: {exc}")
            res.add_section(section, ["Invalid response — see errors."])
            raw["commoncrawl"] = {"index": crawl_id, "error": str(exc)}
            return {}
        returned = len(rows)
        shown = rows[:limit]
        stamps = [row["timestamp"] for row in shown if row.get("timestamp")]
        lines = [f"Source :: Common Crawl index {crawl_id or '(unknown)'} (public HTTPS)"]
        if not shown:
            lines.append("No captures returned for this domain.")
        else:
            lines.append(f"Unique URLs returned :: {returned} (showing {len(shown)})")
            if returned > len(shown):
                lines.append(f"Truncated: showing {len(shown)} of {returned} rows (limit {limit}).")
            elif returned >= limit:
                lines.append(
                    f"Returned row count equals the limit ({limit}); more captures may exist."
                )
            if stamps:
                lines.append(f"Earliest capture in result :: {format_cdx_timestamp(min(stamps))}")
                lines.append(f"Latest capture in result :: {format_cdx_timestamp(max(stamps))}")
            for row in shown:
                stamp = format_cdx_timestamp(row.get("timestamp"))
                lines.append(
                    f"{stamp} [{row.get('status', '')}] {row.get('mime', '')} "
                    f"{util.truncate(row['url'], 300)}"
                )
        res.add_section(section, lines)

        source = "Common Crawl"
        for row in shown:
            _url_findings(res, seen, row["url"], domain, source, confidence="high")
            digest = row.get("digest", "")
            if digest:
                _add_finding(
                    res, seen, "hash", digest, source, confidence="medium",
                    detail="content digest from Common Crawl index "
                    f"(algorithm not specified) for {util.truncate(row['url'], 140)}",
                )
        raw["commoncrawl"] = {
            "index": crawl_id,
            "count": len(shown),
            "returned": returned,
            "earliest": min(stamps) if stamps else "",
            "latest": max(stamps) if stamps else "",
        }
        return {
            "count": len(shown),
            "urls": [row["url"] for row in shown],
            "earliest": min(stamps) if stamps else "",
            "latest": max(stamps) if stamps else "",
        }

    # -- urlscan.io -----------------------------------------------------------
    def _urlscan(
        self,
        ctx: ModuleContext,
        domain: str,
        limit: int,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        """Search urlscan.io and emit URL/host/IP/hash findings."""
        section = "URLSCAN.IO"
        key = getattr(ctx.config, "urlscan_api_key", None)
        headers = {"Accept": "application/json"}
        if key:
            headers["API-Key"] = str(key)
        url = build_urlscan_url(domain)
        try:
            data = ctx.http.get_json(url, timeout=20.0, headers=headers)
            parsed = parse_urlscan(data)
        except Exception as exc:  # noqa: BLE001
            status = getattr(exc, "status", None)
            if status in {401, 403}:
                res.error(
                    "urlscan.io: authentication/authorization failed "
                    "(check config.urlscan_api_key)"
                )
            elif status == 429:
                res.error(
                    "urlscan.io: rate limited (HTTP 429); retry later or configure "
                    "config.urlscan_api_key"
                )
            else:
                res.error(f"urlscan.io: {exc}")
            res.add_section(section, ["Lookup failed — see errors."])
            raw["urlscan"] = {"error": str(exc)}
            return {}
        records = parsed["records"]
        shown = records[:limit]
        lines = ["Source :: urlscan.io search API (public HTTPS; API-Key used when configured)"]
        if not key:
            lines.append(
                "Note :: no API key configured; urlscan.io applies stricter rate limits "
                "to keyless searches."
            )
        if not shown:
            lines.append("No urlscan.io results for this domain.")
        else:
            lines.append(
                f"Results reported by API :: {parsed['total']} (showing {len(shown)}; "
                f"request size=100, limit={limit})"
            )
            if len(records) > len(shown):
                lines.append(
                    f"Truncated: showing {len(shown)} of {len(records)} returned results "
                    f"(limit {limit})."
                )
            if parsed["total"] > len(records):
                lines.append(
                    f"API returned {len(records)} of {parsed['total']} reported results "
                    "(request size=100)."
                )
            for record in shown:
                parts: list[str] = []
                if record["time"]:
                    parts.append(f"[{record['time']}]")
                parts.append(util.truncate(record["url"] or record["task_url"] or "(no page URL)", 200))
                if record["ip"]:
                    parts.append(f"ip={record['ip']}")
                if record["asn"]:
                    parts.append(f"asn={record['asn']}")
                if record["country"]:
                    parts.append(f"country={record['country']}")
                if record["server"]:
                    parts.append(f"server={util.truncate(record['server'], 60)}")
                if record["title"]:
                    parts.append(f"title={util.truncate(record['title'], 80)}")
                if record["result_url"]:
                    parts.append(f"result={record['result_url']}")
                lines.append(" | ".join(parts))
        res.add_section(section, lines)

        source = "urlscan.io"
        for record in shown:
            for url_value in (record["url"], record["task_url"]):
                if url_value:
                    _url_findings(res, seen, url_value, domain, source, confidence="medium")
            if record["result_url"]:
                _add_finding(
                    res, seen, "url", record["result_url"], source, confidence="medium",
                    detail="urlscan.io scan result page",
                )
            host = record["domain"]
            if host:
                etype, ip_text = _ip_literal(host)
                if etype:
                    _add_finding(
                        res, seen, etype, ip_text, source, confidence="medium",
                        detail="page host from urlscan.io is an IP literal",
                    )
                elif host == domain:
                    _add_finding(
                        res, seen, "domain", host, source, confidence="medium",
                        detail="page domain from urlscan.io",
                    )
                elif host.endswith("." + domain):
                    _add_finding(
                        res, seen, "subdomain", host, source, confidence="medium",
                        detail="page domain from urlscan.io",
                    )
                else:
                    _add_finding(
                        res, seen, "host", host, source, confidence="medium",
                        detail="page host outside the target domain",
                    )
            if record["ip"]:
                try:
                    ip = util.parse_ip(record["ip"])
                except ValueError:
                    ip = None
                if ip is not None:
                    _add_finding(
                        res, seen, "ipv6" if ip.version == 6 else "ip", str(ip), source,
                        confidence="medium", detail="page IP from urlscan.io",
                    )
            for key_name, value in record["hashes"]:
                _add_finding(
                    res, seen, "hash", value, source, confidence="medium",
                    detail=f"{key_name} field from urlscan.io result",
                )
        raw["urlscan"] = {
            "total": parsed["total"],
            "returned": len(records),
            "shown": len(shown),
            "has_more": parsed["has_more"],
        }
        return {
            "count": len(shown),
            "urls": [record["url"] for record in shown if record["url"]],
            "times": [record["time"] for record in shown if record["time"]],
        }


MODULE = WebArchiveModule()
