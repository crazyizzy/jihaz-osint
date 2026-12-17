"""Fixture tests for jihaz.modules.webarchive (CDX, Common Crawl, urlscan)."""
from __future__ import annotations

import json
import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import webarchive as webarchive_module
from jihaz.net import HttpError

DOMAIN = "example.com"

CDX_ROWS = [
    ["timestamp", "original", "statuscode", "mimetype"],
    ["20200101000000", "https://example.com/old", "200", "text/html"],
    ["20210202000000", "https://example.com/new", "200", "text/html"],
    ["20210202000000", "https://example.com/old", "200", "text/html"],
]

COLLINFO = [
    {"id": "CC-MAIN-2024-10", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2024-10-index"},
    {"id": "CC-MAIN-2023-50", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2023-50-index"},
]

CC_NDJSON = (
    json.dumps({"url": "https://example.com/page", "timestamp": "20240101000000", "status": "200",
                "mime": "text/html", "digest": "CCDIGEST1"})
    + "\n"
    + json.dumps({"url": "https://example.com/page", "timestamp": "20240201000000", "status": "200",
                  "mime": "text/html", "digest": "CCDIGEST1"})
    + "\n"
)

URLSCAN = {
    "results": [
        {
            "task": {"uuid": "uuid-1", "url": "https://example.com/scan-target", "time": "2024-03-01T00:00:00.000Z"},
            "page": {
                "url": "https://example.com/scan-target",
                "domain": "example.com",
                "ip": "93.184.216.34",
                "asn": "AS15169",
                "country": "us",
                "server": "nginx",
                "status": "200",
                "mime_type": "text/html",
                "title": "Example page",
            },
            "result": "https://urlscan.io/result/uuid-1/",
            "hash": "HASH1",
        }
    ],
    "total": 1,
    "has_more": False,
}


def make_http() -> FakeHttp:
    return FakeHttp(
        json_routes=[
            ("index.commoncrawl.org/collinfo.json", COLLINFO),
            ("urlscan.io/api/v1/search/", URLSCAN),
        ],
        text_routes=[
            ("web.archive.org/cdx/search/cdx", json.dumps(CDX_ROWS)),
            ("index.commoncrawl.org/CC-MAIN-2024-10-index", CC_NDJSON),
        ],
        text_default=HttpError("no text fixture", status=404),
        json_default=HttpError("no json fixture", status=404),
    )


class WebArchiveFixtureTests(unittest.TestCase):
    def run_module(self, http=None, target=DOMAIN, options=None):
        ctx = make_ctx(http or make_http(), make_config())
        return webarchive_module.MODULE.run(ctx, target, options)

    def test_wayback_commoncrawl_and_urlscan(self):
        http = make_http()
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.target, DOMAIN)

        findings = finding_tuples(result)
        expected = {
            ("domain", DOMAIN, "target validation"),
            ("url", "https://example.com/old", "Wayback Machine"),
            ("url", "https://example.com/new", "Wayback Machine"),
            ("domain", DOMAIN, "Wayback Machine"),
            ("url", "https://example.com/page", "Common Crawl"),
            ("hash", "CCDIGEST1", "Common Crawl"),
            ("domain", DOMAIN, "Common Crawl"),
            ("url", "https://example.com/scan-target", "urlscan.io"),
            ("url", "https://urlscan.io/result/uuid-1/", "urlscan.io"),
            ("domain", DOMAIN, "urlscan.io"),
            ("ip", "93.184.216.34", "urlscan.io"),
            ("hash", "HASH1", "urlscan.io"),
        }
        self.assertFalse(expected - findings, f"missing: {expected - findings}")

        raw = result.raw
        self.assertEqual(raw["limit"], 100)
        self.assertEqual(raw["wayback"]["returned"], 2)
        self.assertEqual(raw["wayback"]["count"], 2)
        self.assertEqual(raw["wayback"]["earliest"], "20200101000000")
        self.assertEqual(raw["wayback"]["latest"], "20210202000000")
        self.assertEqual(raw["commoncrawl"]["index"], "CC-MAIN-2024-10")
        self.assertEqual(raw["commoncrawl"]["returned"], 1)
        self.assertEqual(raw["urlscan"]["total"], 1)
        self.assertEqual(raw["urlscan"]["shown"], 1)
        self.assertFalse(raw["urlscan"]["has_more"])

        self.assertIn("https://example.com/old", section_text(result, "WAYBACK MACHINE"))
        self.assertIn("Source :: Common Crawl index CC-MAIN-2024-10", section_text(result, "COMMON CRAWL"))
        self.assertIn("title=Example page", section_text(result, "URLSCAN.IO"))
        timeline = section_text(result, "TIMELINE HIGHLIGHTS")
        self.assertIn("Wayback Machine :: earliest 2020-01-01 00:00:00 UTC; latest 2021-02-02 00:00:00 UTC", timeline)
        self.assertIn("Common Crawl :: earliest 2024-01-01 00:00:00 UTC; latest 2024-01-01 00:00:00 UTC", timeline)
        self.assertIn("urlscan.io :: scans from 2024-03-01T00:00:00.000Z", timeline)
        self.assertIn("Unique URLs collected across sources :: 4", timeline)
        self.assertIn("does not query search engines", section_text(result, "SEARCH DORK LINKS (not fetched)"))

        # The newest Common Crawl index (2024-10) must be selected, not an older listing.
        self.assertTrue(any("CC-MAIN-2024-10-index" in url for url in http.urls))
        self.assertFalse(any("CC-MAIN-2023-50-index" in url for url in http.urls))
        # No search-engine or pivot host was contacted.
        self.assertFalse(any("google.com" in url or "bing.com" in url or "duckduckgo.com" in url for url in http.urls))

    def test_limit_option_truncates_sections_but_keeps_reporting_totals(self):
        result = self.run_module(options={"limit": 1})
        self.assertEqual(result.status, "ok")
        self.assertIn("Truncated: showing 1 of 2 rows (limit 1)", section_text(result, "WAYBACK MACHINE"))
        self.assertEqual(result.raw["wayback"]["returned"], 2)
        self.assertEqual(result.raw["wayback"]["count"], 1)
        self.assertIn("https://example.com/old", section_text(result, "WAYBACK MACHINE"))
        self.assertNotIn("https://example.com/new", section_text(result, "WAYBACK MACHINE"))

    def test_commoncrawl_404_is_not_an_error(self):
        http = make_http()
        http.text_routes = [
            ("index.commoncrawl.org/CC-MAIN-2024-10-index", HttpError("HTTP 404", status=404)),
        ] + [
            (pattern, value) for pattern, value in http.text_routes
            if pattern != "index.commoncrawl.org/CC-MAIN-2024-10-index"
        ]
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.raw["commoncrawl"], {"index": "CC-MAIN-2024-10", "status": 404})
        self.assertIn("No captures found", section_text(result, "COMMON CRAWL"))

    def test_all_sources_failing_is_partial(self):
        http = FakeHttp(
            text_default=HttpError("HTTP 500", status=500),
            json_default=HttpError("HTTP 500", status=500),
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        errors = "\n".join(result.errors)
        self.assertIn("Wayback CDX", errors)
        self.assertIn("Common Crawl collinfo", errors)
        self.assertIn("urlscan.io", errors)
        self.assertIn("Lookup failed", section_text(result, "WAYBACK MACHINE"))
        self.assertIn("Lookup failed", section_text(result, "URLSCAN.IO"))
        self.assertIn(("domain", DOMAIN, "target validation"), finding_tuples(result))

    def test_invalid_domain_fails(self):
        for target in ("not a domain", "localhost", "../etc/passwd", ""):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target=target)
                self.assertEqual(result.status, "failed")
                self.assertEqual(result.findings, [])

    def test_pure_parsers(self):
        rows = webarchive_module.parse_cdx_rows(json.dumps(CDX_ROWS))
        self.assertEqual([row["url"] for row in rows], [
            "https://example.com/old", "https://example.com/new", "https://example.com/old",
        ])
        self.assertEqual(rows[0]["timestamp"], "20200101000000")
        self.assertEqual(rows[0]["status"], "200")
        self.assertEqual(webarchive_module.parse_cdx_rows(""), [])
        with self.assertRaises(ValueError):
            webarchive_module.parse_cdx_rows("<html>error</html>")
        deduped = webarchive_module.dedupe_rows(rows)
        self.assertEqual(len(deduped), 2)
        cc = webarchive_module.parse_commoncrawl(CC_NDJSON)
        self.assertEqual(len(cc), 2)
        with self.assertRaises(ValueError):
            webarchive_module.parse_commoncrawl("<html>error</html>")
        crawl_id, cdx_api = webarchive_module.select_latest_crawl(COLLINFO)
        self.assertEqual(crawl_id, "CC-MAIN-2024-10")
        self.assertEqual(cdx_api, "https://index.commoncrawl.org/CC-MAIN-2024-10-index")
        with self.assertRaises(ValueError):
            webarchive_module.select_latest_crawl([{"id": "x", "cdx-api": "https://evil.example/index"}])
        with self.assertRaises(ValueError):
            webarchive_module.select_latest_crawl({"not": "a list"})
        parsed = webarchive_module.parse_urlscan(URLSCAN)
        self.assertEqual(parsed["total"], 1)
        self.assertEqual(parsed["records"][0]["url"], "https://example.com/scan-target")
        self.assertEqual(parsed["records"][0]["result_url"], "https://urlscan.io/result/uuid-1/")
        self.assertEqual(parsed["records"][0]["hashes"], [("hash", "HASH1")])
        self.assertFalse(parsed["has_more"])
        self.assertEqual(webarchive_module.format_cdx_timestamp("20200101000000"), "2020-01-01 00:00:00 UTC")
        self.assertEqual(webarchive_module.format_cdx_timestamp("20200101"), "2020-01-01")
        self.assertIn("example.com", webarchive_module.build_wayback_url("example.com", 10))
        self.assertIn("limit=10", webarchive_module.build_wayback_url("example.com", 10))
        self.assertIn("domain%3Aexample.com", webarchive_module.build_urlscan_url("example.com"))
        self.assertEqual(webarchive_module.host_from_url("https://Sub.Example.com/x"), "sub.example.com")
        self.assertEqual(webarchive_module.host_from_url("ftp://example.com/x"), "")


if __name__ == "__main__":
    unittest.main()
