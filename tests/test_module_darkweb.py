"""Fixture tests for jihaz.modules.darkweb (crt.sh, Ahmia, Tor-gated .onion fetch)."""
from __future__ import annotations

import json
import unittest
from urllib.parse import urlsplit

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import darkweb as darkweb_module
from jihaz.net import HttpError

ONION1 = "a" * 56 + ".onion"
ONION2 = "b" * 56 + ".onion"
ONION3 = "c" * 56 + ".onion"

CRT_ENTRIES = [
    {
        "common_name": "www.example.com",
        "name_value": "www.example.com\n*.example.com",
        "issuer_name": "CN=R3",
        "not_before": "2024-01-01T00:00:00",
        "serial_number": "1234",
    },
    {
        "common_name": "evil.other.com",
        "name_value": "evil.other.com",
        "issuer_name": "CN=Other",
        "not_before": "2023-01-01T00:00:00",
        "serial_number": "9999",
    },
]

AHMIA_HTML = (
    "<html><body>"
    f'<a href="http://{ONION1}/">Result one</a> '
    f"<p>mirror at {ONION2}</p>"
    "</body></html>"
)

ONION_PAGE = (
    "<html><head><title>Onion Fixture &amp; Co</title></head><body>"
    f'<a href="http://{ONION2}/page">onion link</a>'
    '<a href="https://example.net/x">clearnet link</a>'
    '<a href="javascript:alert(1)">ignored</a>'
    "</body></html>"
)


def onion_host_requests(http):
    """Requested URLs whose host is a .onion address (Ahmia search URLs excluded)."""
    return [url for url in http.urls if (urlsplit(url).hostname or "").lower().endswith(".onion")]


class DarkwebFixtureTests(unittest.TestCase):
    def run_module(self, http, target="example.com", options=None):
        ctx = make_ctx(http, make_config())
        return darkweb_module.MODULE.run(ctx, target, options)

    def test_domain_target_collects_ct_and_ahmia_without_fetching_onions(self):
        http = FakeHttp(
            text_routes=[
                ("crt.sh/?q=", json.dumps(CRT_ENTRIES)),
                ("ahmia.fi/search/", AHMIA_HTML),
            ]
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.raw["target_kind"], "domain")
        self.assertEqual(result.raw["target"], "example.com")

        findings = finding_tuples(result)
        expected = {
            ("domain", "example.com", "target validation"),
            ("domain", "www.example.com", "crt.sh"),
            ("cert", "1234", "crt.sh"),
            ("onion", ONION1, "Ahmia search"),
            ("onion", ONION2, "Ahmia search"),
        }
        self.assertFalse(expected - findings, f"missing: {expected - findings}")
        self.assertNotIn(("onion", ONION3, "Ahmia search"), findings)
        self.assertIn("Unique .onion mentions found :: 2", section_text(result, "AHMIA SEARCH (clearnet index)"))
        self.assertIn("www.example.com", section_text(result, "CERTIFICATE TRANSPARENCY (crt.sh)"))
        self.assertIn("https://ahmia.fi/search/", section_text(result, "PIVOT LINKS (not fetched)"))
        self.assertEqual(result.raw["ahmia"]["found"], 2)
        self.assertEqual(onion_host_requests(http), [])

    def test_onion_target_is_not_fetched_without_verified_tor(self):
        for tor_enabled, tor_verified in ((False, False), (True, False)):
            with self.subTest(tor_enabled=tor_enabled, tor_verified=tor_verified):
                http = FakeHttp(
                    text_routes=[
                        ("ahmia.fi/search/", ""),
                        (f"https://{ONION1}/", ONION_PAGE),
                    ],
                    tor_enabled=tor_enabled,
                    tor_verified=tor_verified,
                )
                result = self.run_module(http, target=ONION1)
                self.assertEqual(result.status, "ok")
                self.assertEqual(result.errors, [])
                self.assertEqual(result.raw["target_kind"], "onion")
                self.assertEqual(result.raw["onion_fetch"]["status"], "skipped")
                self.assertEqual(result.raw["crt"], {"skipped": True})
                self.assertIn(
                    "Tor is not enabled and verified",
                    section_text(result, "ONION PAGE (Tor only)"),
                )
                self.assertEqual(onion_host_requests(http), [])
                findings = finding_tuples(result)
                self.assertIn(("onion", ONION1, "target validation"), findings)
                self.assertFalse(any(f[2] == "onion page" for f in findings))

    def test_onion_target_is_fetched_when_tor_is_verified(self):
        http = FakeHttp(
            text_routes=[
                ("ahmia.fi/search/", ""),
                (f"https://{ONION1}/", ONION_PAGE),
            ],
            tor_enabled=True,
            tor_verified=True,
        )
        result = self.run_module(http, target=ONION1)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.raw["onion_fetch"]["status"], "ok")
        self.assertEqual(result.raw["onion_fetch"]["title"], "Onion Fixture & Co")
        self.assertEqual(result.raw["onion_fetch"]["links_total"], 2)
        self.assertEqual(result.raw["onion_fetch"]["links_shown"], 2)
        findings = finding_tuples(result)
        self.assertIn(("url", f"http://{ONION2}/page", "onion page"), findings)
        self.assertIn(("onion", ONION2, "onion page"), findings)
        self.assertIn(("domain", "example.net", "onion page"), findings)
        self.assertNotIn(("url", "javascript:alert(1)", "onion page"), findings)
        self.assertIn("Title :: Onion Fixture & Co", section_text(result, "ONION PAGE (Tor only)"))
        # Only the target onion page was fetched; onion links found on it were not followed.
        self.assertEqual(onion_host_requests(http), [f"https://{ONION1}/"])

    def test_ct_html_error_and_ahmia_rate_limit_are_reported(self):
        http = FakeHttp(
            text_routes=[
                ("crt.sh/?q=", "<html>rate limited</html>"),
                ("ahmia.fi/search/", HttpError("HTTP 429", status=429)),
            ]
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        errors = "\n".join(result.errors)
        self.assertIn("crt.sh", errors)
        self.assertIn("HTML response", errors)
        self.assertIn("Ahmia: rate limited (HTTP 429)", errors)
        self.assertIn("Query failed", section_text(result, "CERTIFICATE TRANSPARENCY (crt.sh)"))
        self.assertIn("rate-limit", section_text(result, "AHMIA SEARCH (clearnet index)"))

    def test_keyword_target_is_not_treated_as_a_domain(self):
        http = FakeHttp(
            text_routes=[
                ("crt.sh/?q=", json.dumps(CRT_ENTRIES)),
                ("ahmia.fi/search/", AHMIA_HTML),
            ]
        )
        result = self.run_module(http, target="ransomware leaks")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["target_kind"], "keyword")
        self.assertEqual(result.raw["target"], "ransomware leaks")
        self.assertIn("Type :: KEYWORD", section_text(result, "TARGET"))
        # Keyword CT results intentionally carry low confidence and an explanatory note.
        cert_findings = [f for f in result.findings if f.source == "crt.sh"]
        self.assertTrue(cert_findings)
        self.assertTrue(all(f.confidence == "low" for f in cert_findings))
        self.assertIn("Keyword search spans unrelated domains", section_text(result, "CERTIFICATE TRANSPARENCY (crt.sh)"))

    def test_invalid_targets_fail(self):
        for target in ("", "abc.onion", "ftp://example.com/x", "x" * 201):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target=target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_pure_parsers(self):
        self.assertEqual(darkweb_module.classify_target("Example.COM")["kind"], "domain")
        self.assertEqual(darkweb_module.classify_target("https://sub.example.com/x")["value"], "sub.example.com")
        self.assertEqual(darkweb_module.classify_target("ransomware leaks")["kind"], "keyword")
        onion = darkweb_module.classify_target(ONION1)
        self.assertEqual(onion["kind"], "onion")
        self.assertEqual(onion["value"], ONION1)
        self.assertEqual(onion["onion_url"], f"https://{ONION1}/")
        onion_url = darkweb_module.classify_target(f"http://{ONION1}:8080/path?x=1")
        self.assertEqual(onion_url["onion_url"], f"http://{ONION1}:8080/path?x=1")
        self.assertEqual(darkweb_module.onion_base("sub." + ONION1), ONION1)
        self.assertEqual(darkweb_module.onion_base("example.com"), "")
        self.assertEqual(darkweb_module.find_onions(AHMIA_HTML), [ONION1, ONION2])
        self.assertEqual(darkweb_module.parse_title("<title>Hello &amp; World</title>"), "Hello & World")
        self.assertEqual(darkweb_module.parse_title("<html></html>"), "")
        links, total = darkweb_module.extract_links(ONION_PAGE, f"https://{ONION1}/", max_links=10)
        self.assertEqual(total, 2)
        self.assertEqual(links[0], f"http://{ONION2}/page")
        self.assertEqual(links[1], "https://example.net/x")
        links, total = darkweb_module.extract_links(ONION_PAGE, f"https://{ONION1}/", max_links=1)
        self.assertEqual(total, 2)
        self.assertEqual(len(links), 1)
        entries = darkweb_module.parse_crt_json(json.dumps(CRT_ENTRIES))
        self.assertEqual(len(entries), 2)
        with self.assertRaises(ValueError):
            darkweb_module.parse_crt_json("<html>nope</html>")
        with self.assertRaises(ValueError):
            darkweb_module.classify_target("https://abc.onion/")


if __name__ == "__main__":
    unittest.main()
