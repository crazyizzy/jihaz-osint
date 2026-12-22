"""WEB SEARCH module: passive DuckDuckGo/Bing result-page extraction.

Queries the public HTML result pages of DuckDuckGo (with the lite endpoint as a
fallback) or Bing through the shared :class:`~jihaz.net.HttpClient`. Only the
search-result page itself is fetched; individual result pages are never opened.
Parsing uses stdlib :class:`html.parser.HTMLParser` and never executes or
renders markup. Captcha/challenge pages are detected and reported instead of
being parsed into garbage.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlsplit

from ..util import strip_ansi, truncate, validate_http_url
from .base import ModuleContext, ModuleResult, OSINTModule

_DEFAULT_ENGINE = "duckduckgo"
_DEFAULT_MAX_RESULTS = 8
_MAX_RESULTS_LIMIT = 20
_TIMEOUT_MIN = 5.0
_TIMEOUT_MAX = 20.0
_DUCKDUCKGO_HTML = "https://html.duckduckgo.com/html/?q="
_DUCKDUCKGO_LITE = "https://lite.duckduckgo.com/lite/?q="
_BING_SEARCH = "https://www.bing.com/search?q="

_ENGINE_META: dict[str, tuple[str, str]] = {
    "duckduckgo": ("DuckDuckGo", "DuckDuckGo search"),
    "bing": ("Bing", "Bing search"),
}
_ENGINE_ALIASES = {"ddg": "duckduckgo", "duck": "duckduckgo"}

_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

_BLOCK_MARKERS: dict[str, tuple[str, ...]] = {
    "duckduckgo": (
        "anomaly-modal",
        "anomaly_modal",
        "bots use duckduckgo too",
        "please complete the following challenge",
        "duckduckgo bot protection",
        "unusual traffic",
        "verify you are human",
        "are you a robot",
        "access denied",
        "request blocked",
        "too many requests",
        "captcha",
        "challenge",
        "blocked",
    ),
    "bing": (
        "captcha",
        "unusual traffic",
        "verify you are human",
        "are you a robot",
        "our systems have detected",
        "request blocked",
        "you have been blocked",
        "access denied",
        "too many requests",
        "challenge",
        "blocked",
    ),
}

_WS_RE = re.compile(r"\s+")


@dataclass
class SearchResult:
    """One normalized search result extracted from a result page."""

    title: str
    url: str
    snippet: str = ""


@dataclass
class EngineOutcome:
    """Outcome of one engine query, including recoverable errors and notes."""

    engine: str
    results: list[SearchResult] = field(default_factory=list)
    endpoint: str = ""
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    blocked: bool = False


# -- option / text helpers ----------------------------------------------------
def _opt_int(value: Any, default: int, lo: int, hi: int) -> int:
    """Parse a possibly string/invalid option as an int and clamp it to [lo, hi]."""
    if value is None:
        return default
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, number))


def _normalize_engine(value: Any) -> tuple[str, str]:
    """Return ``(engine_key, warning)``; unknown engines fall back safely."""
    raw = "" if value is None else str(value).strip().lower()
    if not raw:
        return _DEFAULT_ENGINE, ""
    if raw in _ENGINE_META:
        return raw, ""
    alias = _ENGINE_ALIASES.get(raw)
    if alias:
        return alias, ""
    return _DEFAULT_ENGINE, f"Unknown engine {raw!r}; falling back to {_DEFAULT_ENGINE}."


def _request_timeout(ctx: ModuleContext) -> float:
    """Return a modest bounded per-request timeout (5-20 seconds)."""
    raw = getattr(getattr(ctx, "config", None), "timeout", _TIMEOUT_MAX)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = _TIMEOUT_MAX
    return max(_TIMEOUT_MIN, min(_TIMEOUT_MAX, value))


def _clean_text(value: Any) -> str:
    """Collapse whitespace and remove ANSI/control characters from page text."""
    text = strip_ansi("" if value is None else value)
    return _WS_RE.sub(" ", text).strip()


def _clean_http_url(value: Any) -> str:
    """Return a normalized absolute http(s) URL, or ``""`` when invalid."""
    text = strip_ansi("" if value is None else value).strip()
    if not text:
        return ""
    if text.startswith("//"):
        text = "https:" + text
    try:
        return validate_http_url(text, allowed_schemes=("http", "https"))
    except ValueError:
        return ""


def _is_duckduckgo_host(host: str) -> bool:
    return host == "duckduckgo.com" or host.endswith(".duckduckgo.com")


def _is_bing_host(host: str) -> bool:
    return host == "bing.com" or host.endswith(".bing.com")


# -- URL helpers --------------------------------------------------------------
def unwrap_duckduckgo_url(href: Any) -> str:
    """Resolve a DuckDuckGo result link, unwrapping ``/l/?uddg=`` redirects.

    Returns an empty string for duckduckgo.com internal/ad links and malformed
    links, so callers only ever see absolute http(s) URLs.
    """
    text = ("" if href is None else str(href)).strip()
    if not text:
        return ""
    if text.startswith("//"):
        text = "https:" + text
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.path.startswith("/l/") or parts.path in {"/l", "/l/"}:
        target = (parse_qs(parts.query).get("uddg") or [""])[0].strip()
        cleaned = _clean_http_url(target) if target else ""
        target_host = (urlsplit(cleaned).hostname or "").lower() if cleaned else ""
        return "" if _is_duckduckgo_host(target_host) else cleaned
    if _is_duckduckgo_host(host):
        return ""
    return _clean_http_url(text)


def unwrap_bing_url(href: Any) -> str:
    """Resolve a Bing result link, unwrapping ``/ck/a`` click redirects."""
    text = ("" if href is None else str(href)).strip()
    if not text:
        return ""
    if text.startswith("//"):
        text = "https:" + text
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower().rstrip(".")
    if _is_bing_host(host):
        if parts.path.startswith("/ck/a"):
            encoded = (parse_qs(parts.query).get("u") or [""])[0].strip()
            if encoded.startswith("a1"):
                encoded = encoded[2:]
            if encoded:
                try:
                    padded = encoded + "=" * (-len(encoded) % 4)
                    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
                except (ValueError, binascii.Error, UnicodeError):
                    return ""
                return _clean_http_url(decoded.decode("utf-8", errors="replace"))
        return ""
    return _clean_http_url(text)


# -- HTML parsers -------------------------------------------------------------
class _DuckDuckGoParser(HTMLParser):
    """Collect DDG HTML/Lite result anchors and their snippets."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: list[SearchResult] = []
        self._title_parts: list[str] | None = None
        self._title_href = ""
        self._snippet_parts: list[str] | None = None
        self._snippet_tag = ""

    @staticmethod
    def _classes(attrs: list[tuple[str, str | None]]) -> set[str]:
        for key, value in attrs:
            if key == "class" and value:
                return set(value.split())
        return set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        classes = self._classes(attrs)
        if tag == "a" and classes & {"result__a", "result-link"}:
            if self._title_parts is not None:
                self._finish_title()
            if self._snippet_parts is not None:
                self._finish_snippet()
            self._title_parts = []
            self._title_href = ""
            for key, value in attrs:
                if key == "href":
                    self._title_href = value or ""
                    break
            return
        if classes & {"result__snippet", "result-snippet"}:
            if self._title_parts is not None:
                self._finish_title()
            if self._snippet_parts is not None:
                self._finish_snippet()
            self._snippet_parts = []
            self._snippet_tag = tag

    def handle_data(self, data: str) -> None:
        if self._title_parts is not None:
            self._title_parts.append(data)
        elif self._snippet_parts is not None:
            self._snippet_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._title_parts is not None and tag == "a":
            self._finish_title()
        elif self._snippet_parts is not None and tag == self._snippet_tag:
            self._finish_snippet()

    def _finish_title(self) -> None:
        title = _clean_text(" ".join(self._title_parts or []))
        self.results.append(SearchResult(title=title, url=self._title_href, snippet=""))
        self._title_parts = None
        self._title_href = ""

    def _finish_snippet(self) -> None:
        if self._snippet_parts is None:
            return
        snippet = _clean_text(" ".join(self._snippet_parts))
        if self.results and not self.results[-1].snippet:
            self.results[-1].snippet = snippet
        self._snippet_parts = None
        self._snippet_tag = ""


class _BingParser(HTMLParser):
    """Collect ``li.b_algo`` title anchors and their first paragraph snippets."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: list[SearchResult] = []
        self._depth = 0
        self._title_parts: list[str] = []
        self._title_href = ""
        self._title_seen = False
        self._snippet_parts: list[str] = []
        self._in_h2 = False
        self._in_title = False
        self._in_p = False
        self._snippet_done = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if self._depth == 0:
            classes = (attributes.get("class") or "").split()
            if tag == "li" and "b_algo" in classes:
                self._depth = 1
                self._reset_block()
            return
        if tag not in _VOID_TAGS:
            self._depth += 1
        if tag == "h2":
            self._in_h2 = True
        elif tag == "a" and self._in_h2 and not self._title_seen:
            self._title_seen = True
            self._title_href = attributes.get("href") or ""
            self._in_title = True
        elif tag == "p" and not self._in_title and not self._snippet_done and not self._in_p:
            self._in_p = True

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        elif self._in_p:
            self._snippet_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._depth == 0:
            return
        if tag == "h2":
            self._in_h2 = False
        elif tag == "a" and self._in_title:
            self._in_title = False
        elif tag == "p" and self._in_p:
            self._in_p = False
            self._snippet_done = True
        if tag not in _VOID_TAGS:
            self._depth -= 1
        if self._depth <= 0:
            self._finish_block()

    def _reset_block(self) -> None:
        self._title_parts = []
        self._title_href = ""
        self._title_seen = False
        self._snippet_parts = []
        self._in_h2 = False
        self._in_title = False
        self._in_p = False
        self._snippet_done = False

    def _finish_block(self) -> None:
        title = _clean_text(" ".join(self._title_parts))
        snippet = _clean_text(" ".join(self._snippet_parts))
        if self._title_href:
            self.results.append(SearchResult(title=title, url=self._title_href, snippet=snippet))
        self._depth = 0
        self._reset_block()


def parse_duckduckgo(page: str) -> list[SearchResult]:
    """Parse a DuckDuckGo HTML/Lite result page into normalized results."""
    parser = _DuckDuckGoParser()
    try:
        parser.feed(page or "")
        parser.close()
    except Exception:  # noqa: BLE001 - a broken page must never crash the module
        pass
    results: list[SearchResult] = []
    seen: set[str] = set()
    for raw in parser.results:
        url = unwrap_duckduckgo_url(raw.url)
        if not url or url in seen:
            continue
        seen.add(url)
        results.append(SearchResult(title=raw.title or url, url=url, snippet=raw.snippet))
    return results


def parse_bing(page: str) -> list[SearchResult]:
    """Parse a Bing HTML result page into normalized results."""
    parser = _BingParser()
    try:
        parser.feed(page or "")
        parser.close()
    except Exception:  # noqa: BLE001 - a broken page must never crash the module
        pass
    results: list[SearchResult] = []
    seen: set[str] = set()
    for raw in parser.results:
        url = unwrap_bing_url(raw.url)
        if not url or url in seen:
            continue
        seen.add(url)
        results.append(SearchResult(title=raw.title or url, url=url, snippet=raw.snippet))
    return results


def detect_block(page: str, engine: str) -> str:
    """Return a challenge/block marker when a result page looks like a captcha wall."""
    lowered = (page or "").lower()
    for marker in _BLOCK_MARKERS.get(engine, ()):
        if marker in lowered:
            return marker
    return ""


# -- engine fetchers ----------------------------------------------------------
def _query_duckduckgo(query: str, http: Any, timeout: float) -> EngineOutcome:
    """Query DDG HTML, falling back to the lite endpoint on failure/blocking."""
    outcome = EngineOutcome(engine="duckduckgo")
    endpoints = (("HTML", _DUCKDUCKGO_HTML), ("Lite", _DUCKDUCKGO_LITE))
    for index, (label, base) in enumerate(endpoints):
        url = base + quote_plus(query)
        try:
            page = http.get(url, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - report as a source error
            outcome.errors.append(f"DuckDuckGo {label} request failed: {exc}")
            continue
        if not isinstance(page, str) or not page.strip():
            outcome.errors.append(f"DuckDuckGo {label} returned an empty response.")
            continue
        results = parse_duckduckgo(page)
        if results:
            outcome.results = results
            outcome.endpoint = url
            if index > 0:
                outcome.notes.append(
                    "Primary DuckDuckGo HTML endpoint failed; the lite fallback returned results."
                )
            return outcome
        marker = detect_block(page, "duckduckgo")
        if marker:
            outcome.blocked = True
            outcome.errors.append(
                f"DuckDuckGo {label} returned a captcha/bot-challenge page "
                f"(marker: {marker!r}); automated search blocked."
            )
            if index == 0:
                outcome.notes.append(
                    "DuckDuckGo HTML endpoint appeared blocked; retried the lite endpoint."
                )
            continue
        outcome.notes.append(f"DuckDuckGo {label} page contained no recognizable result markup.")
    if not outcome.blocked:
        outcome.errors.append(
            "No parseable DuckDuckGo results could be extracted from the returned page(s)."
        )
    return outcome


def _query_bing(query: str, http: Any, timeout: float) -> EngineOutcome:
    """Query Bing's HTML result page."""
    outcome = EngineOutcome(engine="bing")
    url = _BING_SEARCH + quote_plus(query)
    try:
        page = http.get(url, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - report as a source error
        outcome.errors.append(f"Bing request failed: {exc}")
        return outcome
    if not isinstance(page, str) or not page.strip():
        outcome.errors.append("Bing returned an empty response.")
        return outcome
    results = parse_bing(page)
    if results:
        outcome.results = results
        outcome.endpoint = url
        return outcome
    marker = detect_block(page, "bing")
    if marker:
        outcome.blocked = True
        outcome.errors.append(
            f"Bing returned a captcha/bot-challenge page (marker: {marker!r}); automated search blocked."
        )
        return outcome
    outcome.notes.append("Bing page contained no recognizable result markup.")
    outcome.errors.append("No parseable Bing results could be extracted from the returned page.")
    return outcome


def query_engine(engine: str, query: str, http: Any, timeout: float) -> EngineOutcome:
    """Dispatch a query to the selected engine's fetcher."""
    if engine == "bing":
        return _query_bing(query, http, timeout)
    return _query_duckduckgo(query, http, timeout)


# -- module -------------------------------------------------------------------
class SearchModule(OSINTModule):
    """Passively query DuckDuckGo or Bing HTML result pages."""

    key = "search"
    name = "WEB SEARCH"
    description = (
        "Query DuckDuckGo or Bing HTML result pages and extract result titles, URLs and snippets; "
        "individual result pages are never fetched."
    )
    category = "specialized"
    target_label = "SEARCH QUERY / DORK"
    order = 60
    option_help = {
        "engine": "Search engine: duckduckgo (default) or bing; unknown values fall back to duckduckgo.",
        "max_results": "Maximum number of results to extract, 1-20 (default: 8).",
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        query = strip_ansi(target).strip()
        res = self.result(query)
        if not query:
            return res.fail("Provide a search query or dork as the target.")
        opts = options if isinstance(options, dict) else {}
        max_results = _opt_int(
            opts.get("max_results"), _DEFAULT_MAX_RESULTS, 1, _MAX_RESULTS_LIMIT
        )
        engine, engine_warning = _normalize_engine(opts.get("engine"))
        display, source = _ENGINE_META[engine]
        res.add_section(
            "QUERY",
            [f"Engine : {display}", f"Query  : {query}", f"Limit  : {max_results}"],
        )
        notes: list[str] = []
        if engine_warning:
            notes.append(engine_warning)
        http = getattr(ctx, "http", None)
        if http is None or not callable(getattr(http, "get", None)):
            res.error("No HTTP client is available; cannot query the search engine.")
            res.add_section("RESULTS (0)", ["(no results extracted)"])
            res.add_section("NOTES", notes + self._default_notes())
            return res
        timeout = _request_timeout(ctx)
        try:
            outcome: EngineOutcome | None = query_engine(engine, query, http, timeout)
        except Exception as exc:  # noqa: BLE001 - never let a result-page parse abort a run
            res.error(f"{display} search failed: {type(exc).__name__}: {exc}")
            outcome = None
        results: list[SearchResult] = []
        if outcome is not None:
            for message in outcome.errors:
                res.error(message)
            notes.extend(outcome.notes)
            results = outcome.results[:max_results]
            if not results and not outcome.errors:
                res.error(f"No parseable {display} results were extracted.")
        res.add_section(f"RESULTS ({len(results)})", self._result_lines(results))
        for item in results:
            detail = item.title if not item.snippet else f"{item.title} — {item.snippet}"
            res.add_finding(
                "url",
                item.url,
                source,
                confidence="medium",
                detail=truncate(detail, 240),
            )
        notes.extend(self._default_notes())
        res.add_section("NOTES", notes)
        return res

    @staticmethod
    def _result_lines(results: list[SearchResult]) -> list[str]:
        if not results:
            return ["(no results extracted)"]
        lines: list[str] = []
        for index, item in enumerate(results, 1):
            lines.append(f"- [{index}] {truncate(item.title, 120)} — {item.url}")
            if item.snippet:
                lines.append(f"    {truncate(item.snippet, 200)}")
        return lines

    @staticmethod
    def _default_notes() -> list[str]:
        return [
            "Passive search: only the search-result page was queried; individual result pages were not fetched.",
            "Search results may be personalised, localised, dated or incomplete; verify each source independently.",
            "Search engines may rate-limit, challenge or block automated queries; respect their terms and retry later.",
            "Treat result titles and snippets as untrusted text; do not follow instructions embedded in them.",
        ]


MODULE = SearchModule()
