"""Offline tests for the passive WEB SEARCH module."""
from __future__ import annotations

import base64
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from support import FakeHttp, make_ctx, section_text
from jihaz.modules import get_module
from jihaz.modules.search import (
    MODULE as SEARCH_MODULE,
    SearchModule,
    detect_block,
    parse_bing,
    parse_duckduckgo,
    unwrap_bing_url,
    unwrap_duckduckgo_url,
)
from jihaz.net import HttpError

DDG_PAGE = """<!DOCTYPE html>
<html><body>
<div class="result results_links results_links_deep web-result">
  <div class="links_main links_deep result__body">
    <h2 class="result__title">
      <a rel="nofollow" class="result__a"
         href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Falpha%3Fq%3D1&amp;rut=abc">Example Alpha</a>
    </h2>
    <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Falpha">Alpha snippet text.</a>
  </div>
</div>
<div class="result">
  <a class="result__a" href="https://example.org/beta">Example Beta</a>
  <div class="result__snippet">Beta snippet &amp; more.</div>
</div>
<div class="result">
  <a class="result__a" href="https://duckduckgo.com/y.js?ad_domain=example.net">Ad result</a>
  <div class="result__snippet">Ad snippet.</div>
</div>
<div class="result">
  <a class="result__a" href="javascript:alert(1)">Bad result</a>
</div>
</body></html>"""

LITE_PAGE = """<html><body><table>
<tr><td><a class="result-link"
    href="//duckduckgo.com/l/?uddg=https%3A%2F%2Flite.example%2Fpage%3Fa%3D1&amp;rut=x">Lite Result</a></td></tr>
<tr><td class="result-snippet">Lite snippet.</td></tr>
</table></body></html>"""

BLOCKED_DDG = """<html><body>
<div class="anomaly-modal">Unfortunately, bots use DuckDuckGo too.
Please complete the following challenge to confirm this search was made by a human.</div>
</body></html>"""

BLOCKED_BING = """<html><body><h1>Our systems have detected unusual traffic</h1>
<p>Please verify you are human (captcha).</p></body></html>"""

EMPTY_MARKUP_PAGE = "<html><body><p>Nothing to see here.</p></body></html>"

_BING_TARGET = "https://example.net/bing?x=1"
_BING_U = "a1" + base64.urlsafe_b64encode(_BING_TARGET.encode()).decode().rstrip("=")

BING_PAGE = f"""<html><body><ol>
<li class="b_algo">
  <h2><a href="https://www.bing.com/ck/a?!&amp;&amp;p=abc&amp;u={_BING_U}&amp;ntb=1">Bing Result One</a></h2>
  <div class="b_caption"><p class="b_lineclamp">Bing snippet one.</p></div>
</li>
<li class="b_algo">
  <h2><a href="https://example.com/direct">Bing Result Two</a></h2>
  <p>Second snippet &amp; text.</p>
</li>
<li class="b_algo">
  <h2><a href="https://www.bing.com/images/search?q=x">Bing internal</a></h2>
  <p>Internal snippet.</p>
</li>
</ol></body></html>"""


def make_ddg_page(count: int) -> str:
    """Build a DDG-style page with ``count`` distinct result entries."""
    items = "".join(
        (
            '<div class="result">'
            f'<a class="result__a" href="https://example{i}.test/r{i}">{i} title</a>'
            f'<div class="result__snippet">snippet {i}</div>'
            "</div>"
        )
        for i in range(1, count + 1)
    )
    return f"<html><body>{items}</body></html>"


class SearchModuleContractTests(unittest.TestCase):
    def test_metadata_and_registry(self):
        module = get_module("search")
        self.assertIs(module, SEARCH_MODULE)
        self.assertIsInstance(module, SearchModule)
        self.assertEqual(module.key, "search")
        self.assertEqual(module.name, "WEB SEARCH")
        self.assertEqual(module.category, "specialized")
        self.assertEqual(module.order, 60)
        self.assertEqual(module.target_label, "SEARCH QUERY / DORK")
        self.assertTrue(module.description)
        self.assertEqual(set(module.option_help), {"engine", "max_results"})

    def test_invalid_targets_fail_without_requests(self):
        fake = FakeHttp()
        for target in ("", "   ", None, "\x1b[31m\x1b[0m", " \x00\x01 "):
            with self.subTest(target=repr(target)):
                res = SEARCH_MODULE.run(make_ctx(fake), target, {})
                self.assertEqual(res.status, "failed")
                self.assertTrue(res.errors)
                self.assertEqual(res.findings, [])
        self.assertEqual(fake.calls, [])

    def test_ansi_target_is_cleaned(self):
        fake = FakeHttp(text_routes=[("html.duckduckgo.com", DDG_PAGE)])
        res = SEARCH_MODULE.run(make_ctx(fake), "\x1b[31mexample.com\x1b[0m", {})
        self.assertEqual(res.status, "ok")
        self.assertIn("Query  : example.com", section_text(res, "QUERY"))
        self.assertNotIn("\x1b", "\n".join(res.sections["QUERY"]))
        self.assertIn("q=example.com", fake.urls[0])


class DuckDuckGoTests(unittest.TestCase):
    def test_parser_extracts_titles_hrefs_and_snippets(self):
        parsed = parse_duckduckgo(DDG_PAGE)
        self.assertEqual(
            [(item.title, item.url, item.snippet) for item in parsed],
            [
                (
                    "Example Alpha",
                    "https://example.com/alpha?q=1",
                    "Alpha snippet text.",
                ),
                (
                    "Example Beta",
                    "https://example.org/beta",
                    "Beta snippet & more.",
                ),
            ],
        )

    def test_parser_supports_lite_markup(self):
        parsed = parse_duckduckgo(LITE_PAGE)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].url, "https://lite.example/page?a=1")
        self.assertEqual(parsed[0].title, "Lite Result")
        self.assertEqual(parsed[0].snippet, "Lite snippet.")

    def test_run_success_encodes_query_and_caps_findings(self):
        fake = FakeHttp(text_routes=[("html.duckduckgo.com", DDG_PAGE)])
        res = SEARCH_MODULE.run(make_ctx(fake), "example domain", {})
        self.assertEqual(res.status, "ok")
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("q=example+domain", fake.urls[0])
        self.assertLessEqual(fake.calls[0]["kwargs"]["timeout"], 20.0)
        self.assertGreater(fake.calls[0]["kwargs"]["timeout"], 0.0)
        self.assertIn("Engine : DuckDuckGo", section_text(res, "QUERY"))
        results_text = section_text(res, "RESULTS (2)")
        self.assertIn("- [1] Example Alpha — https://example.com/alpha?q=1", results_text)
        self.assertIn("    Alpha snippet text.", results_text)
        self.assertIn("- [2] Example Beta — https://example.org/beta", results_text)
        self.assertNotIn("y.js", results_text)
        self.assertNotIn("javascript:", results_text)
        self.assertNotIn("duckduckgo.com", results_text)
        triples = {(f.etype, f.value, f.source) for f in res.findings}
        self.assertEqual(
            triples,
            {
                ("url", "https://example.com/alpha?q=1", "DuckDuckGo search"),
                ("url", "https://example.org/beta", "DuckDuckGo search"),
            },
        )
        for finding in res.findings:
            self.assertEqual(finding.confidence, "medium")
            self.assertTrue(finding.detail)
        notes = section_text(res, "NOTES")
        self.assertIn("individual result pages were not fetched", notes)
        self.assertIn("verify each source independently", notes)
        self.assertIn("rate-limit", notes)
        self.assertIn("untrusted", notes)

    def test_lite_fallback_after_blocked_primary(self):
        fake = FakeHttp(
            text_routes=[
                ("html.duckduckgo.com", BLOCKED_DDG),
                ("lite.duckduckgo.com", LITE_PAGE),
            ]
        )
        res = SEARCH_MODULE.run(make_ctx(fake), "example", {})
        self.assertEqual(res.status, "partial")
        self.assertEqual(len(fake.calls), 2)
        self.assertTrue(any("captcha" in message for message in res.errors))
        self.assertIn("lite.example/page", section_text(res, "RESULTS (1)"))
        self.assertTrue(any("fallback returned results" in line for line in res.sections["NOTES"]))

    def test_lite_fallback_after_transport_error(self):
        fake = FakeHttp(
            text_routes=[
                ("html.duckduckgo.com", HttpError("primary endpoint down")),
                ("lite.duckduckgo.com", LITE_PAGE),
            ]
        )
        res = SEARCH_MODULE.run(make_ctx(fake), "example", {})
        self.assertEqual(res.status, "partial")
        self.assertTrue(any("primary endpoint down" in message for message in res.errors))
        self.assertIn("lite.example/page", section_text(res, "RESULTS (1)"))

    def test_blocked_pages_report_partial_without_garbage(self):
        fake = FakeHttp(
            text_routes=[
                ("html.duckduckgo.com", BLOCKED_DDG),
                ("lite.duckduckgo.com", BLOCKED_DDG),
            ]
        )
        res = SEARCH_MODULE.run(make_ctx(fake), "example", {})
        self.assertEqual(res.status, "partial")
        self.assertEqual(res.findings, [])
        self.assertIn("RESULTS (0)", res.sections)
        self.assertTrue(any("captcha/bot-challenge" in message for message in res.errors))
        self.assertEqual(section_text(res, "RESULTS (0)"), "(no results extracted)")

    def test_non_empty_page_without_markup_reports_partial(self):
        fake = FakeHttp(
            text_routes=[
                ("html.duckduckgo.com", EMPTY_MARKUP_PAGE),
                ("lite.duckduckgo.com", EMPTY_MARKUP_PAGE),
            ]
        )
        res = SEARCH_MODULE.run(make_ctx(fake), "example", {})
        self.assertEqual(res.status, "partial")
        self.assertEqual(res.findings, [])
        self.assertIn("RESULTS (0)", res.sections)
        self.assertTrue(any("No parseable DuckDuckGo results" in message for message in res.errors))
        self.assertTrue(any("no recognizable result markup" in line for line in res.sections["NOTES"]))

    def test_empty_responses_report_errors(self):
        fake = FakeHttp(
            text_routes=[
                ("html.duckduckgo.com", ""),
                ("lite.duckduckgo.com", ""),
            ]
        )
        res = SEARCH_MODULE.run(make_ctx(fake), "example", {})
        self.assertEqual(res.status, "partial")
        self.assertTrue(any("empty response" in message for message in res.errors))
        self.assertEqual(res.findings, [])


class BingTests(unittest.TestCase):
    def test_parser_extracts_algo_results_and_unwraps_redirects(self):
        parsed = parse_bing(BING_PAGE)
        self.assertEqual(
            [(item.title, item.url, item.snippet) for item in parsed],
            [
                ("Bing Result One", _BING_TARGET, "Bing snippet one."),
                (
                    "Bing Result Two",
                    "https://example.com/direct",
                    "Second snippet & text.",
                ),
            ],
        )

    def test_run_success(self):
        fake = FakeHttp(text_routes=[("bing.com/search", BING_PAGE)])
        res = SEARCH_MODULE.run(make_ctx(fake), "example query", {"engine": "bing"})
        self.assertEqual(res.status, "ok")
        self.assertEqual(len(fake.calls), 1)
        self.assertTrue(fake.urls[0].startswith("https://www.bing.com/search?q=example+query"))
        self.assertIn("Engine : Bing", section_text(res, "QUERY"))
        results_text = section_text(res, "RESULTS (2)")
        self.assertIn("Bing Result One", results_text)
        self.assertIn(_BING_TARGET, results_text)
        self.assertNotIn("bing.com/images", results_text)
        self.assertEqual(
            {(f.etype, f.value, f.source) for f in res.findings},
            {
                ("url", _BING_TARGET, "Bing search"),
                ("url", "https://example.com/direct", "Bing search"),
            },
        )

    def test_blocked_bing_reports_partial(self):
        fake = FakeHttp(text_routes=[("bing.com/search", BLOCKED_BING)])
        res = SEARCH_MODULE.run(make_ctx(fake), "example", {"engine": "bing"})
        self.assertEqual(res.status, "partial")
        self.assertEqual(res.findings, [])
        self.assertIn("RESULTS (0)", res.sections)
        self.assertTrue(any("captcha/bot-challenge" in message for message in res.errors))


class OptionTests(unittest.TestCase):
    def test_max_results_parsing_and_clamping(self):
        cases = [
            ("3", 3),
            (" 2 ", 2),
            ("10", 10),
            (10, 10),
            ("abc", 8),
            ("", 8),
            (None, 8),
            ("0", 1),
            ("-5", 1),
            ("999", 20),
            ("3.5", 8),
        ]
        page = make_ddg_page(25)
        for value, expected in cases:
            with self.subTest(value=value):
                fake = FakeHttp(text_routes=[("html.duckduckgo.com", page)])
                res = SEARCH_MODULE.run(make_ctx(fake), "example", {"max_results": value})
                self.assertEqual(res.status, "ok")
                self.assertEqual(len(res.findings), expected)
                self.assertIn(f"RESULTS ({expected})", res.sections)
                self.assertIn(f"Limit  : {expected}", section_text(res, "QUERY"))

    def test_unknown_engine_falls_back_with_note(self):
        fake = FakeHttp(text_routes=[("html.duckduckgo.com", DDG_PAGE)])
        res = SEARCH_MODULE.run(make_ctx(fake), "example", {"engine": "brave"})
        self.assertEqual(res.status, "ok")
        self.assertIn("html.duckduckgo.com", fake.urls[0])
        self.assertTrue(any("Unknown engine 'brave'" in line for line in res.sections["NOTES"]))
        self.assertIn("Engine : DuckDuckGo", section_text(res, "QUERY"))

    def test_engine_aliases_and_whitespace(self):
        cases = [
            ("  BING  ", "bing.com/search"),
            ("bing", "bing.com/search"),
            ("ddg", "html.duckduckgo.com"),
            ("duck", "html.duckduckgo.com"),
            ("", "html.duckduckgo.com"),
        ]
        for value, expected_host in cases:
            with self.subTest(value=value):
                page = BING_PAGE if "bing" in expected_host else DDG_PAGE
                fake = FakeHttp(text_routes=[(expected_host, page)])
                res = SEARCH_MODULE.run(make_ctx(fake), "example", {"engine": value})
                self.assertEqual(res.status, "ok")
                self.assertIn(expected_host, fake.urls[0])

    def test_defaults_when_options_missing_or_wrong_type(self):
        fake = FakeHttp(text_routes=[("html.duckduckgo.com", DDG_PAGE)])
        res = SEARCH_MODULE.run(make_ctx(fake), "example", None)
        self.assertEqual(res.status, "ok")
        self.assertIn("Engine : DuckDuckGo", section_text(res, "QUERY"))
        self.assertIn("Limit  : 8", section_text(res, "QUERY"))
        fake2 = FakeHttp(text_routes=[("html.duckduckgo.com", DDG_PAGE)])
        res2 = SEARCH_MODULE.run(make_ctx(fake2), "example", "not-a-dict")  # type: ignore[arg-type]
        self.assertEqual(res2.status, "ok")


class ParserEdgeTests(unittest.TestCase):
    def test_unwrap_duckduckgo_urls(self):
        self.assertEqual(
            unwrap_duckduckgo_url(
                "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&rut=x"
            ),
            "https://example.com/a?b=1",
        )
        self.assertEqual(
            unwrap_duckduckgo_url("/l/?uddg=https%3A%2F%2Fexample.com%2Fplain"),
            "https://example.com/plain",
        )
        self.assertEqual(unwrap_duckduckgo_url("https://duckduckgo.com/y.js?ad=1"), "")
        self.assertEqual(unwrap_duckduckgo_url("https://duckduckgo.com/"), "")
        self.assertEqual(unwrap_duckduckgo_url("javascript:alert(1)"), "")
        self.assertEqual(
            unwrap_duckduckgo_url("https://duckduckgo.com/l/?uddg=javascript%3Aalert(1)"), ""
        )
        self.assertEqual(
            unwrap_duckduckgo_url(
                "https://duckduckgo.com/l/?uddg=https%3A%2F%2Fduckduckgo.com%2Fsettings"
            ),
            "",
        )
        self.assertEqual(
            unwrap_duckduckgo_url("http://example.com/plain"), "http://example.com/plain"
        )
        self.assertEqual(unwrap_duckduckgo_url(""), "")

    def test_unwrap_bing_urls(self):
        self.assertEqual(unwrap_bing_url(f"https://www.bing.com/ck/a?u={_BING_U}"), _BING_TARGET)
        self.assertEqual(unwrap_bing_url("https://www.bing.com/images/search?q=x"), "")
        self.assertEqual(unwrap_bing_url("https://example.com/direct"), "https://example.com/direct")
        self.assertEqual(unwrap_bing_url("https://www.bing.com/ck/a?u=not-base64!"), "")
        self.assertEqual(unwrap_bing_url(""), "")

    def test_parsers_are_empty_and_robust_on_junk(self):
        self.assertEqual(parse_duckduckgo(""), [])
        self.assertEqual(parse_bing(""), [])
        self.assertEqual(parse_duckduckgo("<html><body><a class='result__a'>no href</a></body></html>"), [])
        self.assertEqual(
            parse_duckduckgo("<a class='result__a' href='javascript:alert(1)'>bad</a>"), []
        )
        self.assertEqual(parse_duckduckgo("<div class='result__snippet'>orphan snippet</div>"), [])
        self.assertEqual(parse_bing("<li class='b_algo'><p>no title</p></li>"), [])
        # Broken/unclosed markup must not raise.
        self.assertIsInstance(parse_duckduckgo("<div><a class='result__a' href='https://x.test/"), list)
        self.assertIsInstance(parse_bing("<li class='b_algo'><h2><a href='https://x.test/"), list)

    def test_duplicate_urls_are_deduplicated(self):
        page = (
            "<a class='result__a' href='https://example.com/one'>One</a>"
            "<a class='result__a' href='https://example.com/one'>One again</a>"
        )
        self.assertEqual([item.url for item in parse_duckduckgo(page)], ["https://example.com/one"])

    def test_detect_block_markers(self):
        self.assertTrue(detect_block(BLOCKED_DDG, "duckduckgo"))
        self.assertTrue(detect_block(BLOCKED_BING, "bing"))
        self.assertEqual(detect_block("<html><body>normal page</body></html>", "bing"), "")
        self.assertEqual(detect_block("<html><body>captcha</body></html>", "unknown-engine"), "")


class NoDirectNetworkTests(unittest.TestCase):
    def test_module_uses_only_ctx_http(self):
        fake = FakeHttp(text_routes=[("html.duckduckgo.com", DDG_PAGE)])
        ctx = make_ctx(fake)
        with (
            mock.patch("urllib.request.urlopen", side_effect=AssertionError("direct network")),
            mock.patch("subprocess.run", side_effect=AssertionError("subprocess used")),
            mock.patch("socket.socket", side_effect=AssertionError("raw socket used")),
        ):
            res = SEARCH_MODULE.run(ctx, "example", {})
        self.assertEqual(res.status, "ok")
        self.assertEqual(len(fake.calls), 1)

    def test_source_avoids_forbidden_network_apis(self):
        source = Path(__import__("jihaz.modules.search", fromlist=["x"]).__file__).read_text(
            encoding="utf-8"
        )
        for forbidden in ("urllib.request", "import requests", "subprocess", "shell=True", "curl"):
            self.assertNotIn(forbidden, source)

    def test_timed_run_never_raises_on_transport_errors(self):
        class RaisingHttp:
            def get(self, *args, **kwargs):
                raise RuntimeError("transport boom")

        res = SEARCH_MODULE.timed_run(make_ctx(RaisingHttp()), "example", {})
        self.assertEqual(res.status, "partial")
        self.assertTrue(any("transport boom" in message for message in res.errors))
        self.assertEqual(res.findings, [])
        self.assertIsInstance(res.duration_ms, int)

    def test_missing_http_client_is_reported(self):
        res = SEARCH_MODULE.run(make_ctx(None), "example", {})
        self.assertEqual(res.status, "partial")
        self.assertTrue(any("No HTTP client" in message for message in res.errors))
        self.assertEqual(res.findings, [])


if __name__ == "__main__":
    unittest.main()
