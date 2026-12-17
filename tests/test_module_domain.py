"""Fixture tests for jihaz.modules.domain (DoH, crt.sh, RDAP, active probes)."""
from __future__ import annotations

import json
import unittest
from urllib.parse import parse_qs, urlsplit

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import domain as domain_module
from jihaz.net import HttpError

DOMAIN = "example.com"

DOH_ANSWERS = {
    ("example.com", "NS"): [{"data": "ns1.example.com."}, {"data": "ns2.example.com."}],
    ("example.com", "A"): [{"data": "93.184.216.34"}],
    ("example.com", "AAAA"): [{"data": "2606:2800:220:1:248:1893:25c8:1946"}],
    ("example.com", "MX"): [{"data": "10 mail.example.com."}],
    ("example.com", "TXT"): [
        {"data": '"v=spf1 include:_spf.example.com -all"'},
        {"data": '"google-site-verification=abc"'},
    ],
    ("example.com", "CAA"): [{"data": '0 issue "letsencrypt.org"'}],
    ("example.com", "SOA"): [
        {"data": "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600"}
    ],
    ("_dmarc.example.com", "TXT"): [{"data": '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'}],
    ("default._domainkey.example.com", "TXT"): [
        {"data": '"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQD"'}
    ],
}

CRT_ENTRIES = [
    {
        "common_name": "www.example.com",
        "name_value": "www.example.com\n*.example.com",
        "issuer_name": "CN=R3",
        "not_before": "2024-01-01T00:00:00",
        "serial_number": "1234",
    },
    {
        "common_name": "api.example.com",
        "name_value": "api.example.com",
        "issuer_name": "CN=R3",
        "not_before": "2024-02-01T00:00:00",
        "serial_number": "5678",
    },
    {
        "common_name": "evil.other.com",
        "name_value": "evil.other.com",
        "issuer_name": "CN=Other",
        "not_before": "2023-01-01T00:00:00",
        "serial_number": "9999",
    },
]

RDAP = {
    "ldhName": "EXAMPLE.COM",
    "handle": "2336799_DOMAIN_COM-VRSN",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2025-08-13T04:00:00Z"},
    ],
    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
    "entities": [
        {
            "roles": ["registrar"],
            "handle": "376",
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, Inc."]]],
            "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
        }
    ],
}

SECURITY_TXT = (
    "Contact: mailto:security@example.com\n"
    "Contact: https://example.com/security\n"
    "Expires: 2030-01-01T00:00:00Z\n"
    "Policy: https://example.com/policy\n"
    "Preferred-Languages: en\n"
)

ROBOTS = "User-agent: *\nAllow: /public\nDisallow: /admin\nSitemap: https://example.com/sitemap.xml\n"


def doh_default(url: str):
    """Answer DoH queries from DOH_ANSWERS; unknown non-DoH URLs are fixture misses."""
    parts = urlsplit(url)
    if parts.hostname in {"dns.google", "cloudflare-dns.com"}:
        query = parse_qs(parts.query)
        name = query.get("name", [""])[0].lower()
        rtype = query.get("type", [""])[0].upper()
        return {"Answer": DOH_ANSWERS.get((name, rtype), [])}
    raise HttpError(f"no fixture for {url}", url=url, status=404)


def make_http() -> FakeHttp:
    return FakeHttp(
        json_routes=[("rdap.org/domain/example.com", RDAP)],
        text_routes=[
            ("https://example.com/.well-known/security.txt", SECURITY_TXT),
            ("https://example.com/robots.txt", ROBOTS),
            ("crt.sh/?q=", json.dumps(CRT_ENTRIES)),
        ],
        json_default=doh_default,
        text_default=HttpError("no text fixture", status=404),
    )


class DomainFixtureTests(unittest.TestCase):
    def run_module(self, http=None, target=DOMAIN, options=None):
        ctx = make_ctx(http or make_http(), make_config())
        return domain_module.MODULE.run(ctx, target, options)

    def test_dns_ct_rdap_and_active_probes(self):
        http = make_http()
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.target, DOMAIN)
        self.assertEqual(result.risk, "info")

        findings = finding_tuples(result)
        expected = {
            ("domain", "example.com", "target validation"),
            ("ip", "93.184.216.34", "DNS-over-HTTPS"),
            ("ipv6", "2606:2800:220:1:248:1893:25c8:1946", "DNS-over-HTTPS"),
            ("host", "ns1.example.com", "DNS-over-HTTPS"),
            ("host", "ns2.example.com", "DNS-over-HTTPS"),
            ("host", "mail.example.com", "DNS-over-HTTPS"),
            ("org", "letsencrypt.org", "DNS-over-HTTPS (CAA)"),
            ("host", "default._domainkey.example.com", "DNS-over-HTTPS"),
            ("subdomain", "www.example.com", "crt.sh"),
            ("subdomain", "api.example.com", "crt.sh"),
            ("cert", "1234", "crt.sh"),
            ("cert", "5678", "crt.sh"),
            ("domain", "example.com", "RDAP"),
            ("org", "Example Registrar, Inc.", "RDAP"),
            ("host", "a.iana-servers.net", "RDAP"),
            ("host", "b.iana-servers.net", "RDAP"),
            ("email", "security@example.com", "security.txt (active GET)"),
            ("url", "https://example.com/security", "security.txt (active GET)"),
            ("url", "https://example.com/policy", "security.txt (active GET)"),
            ("url", "https://example.com/sitemap.xml", "robots.txt (active GET)"),
        }
        missing = expected - findings
        self.assertFalse(missing, f"missing findings: {missing}")
        # Out-of-scope certificate names must not be reported.
        self.assertNotIn(("subdomain", "evil.other.com", "crt.sh"), findings)
        self.assertNotIn(("domain", "evil.other.com", "crt.sh"), findings)

        raw = result.raw
        self.assertEqual(raw["dns"]["A"], ["93.184.216.34"])
        self.assertFalse(raw["wildcard_dns"])
        self.assertEqual(raw["email_auth"]["spf"]["all"], "-all")
        self.assertEqual(raw["email_auth"]["dmarc"]["p"], "reject")
        self.assertEqual([item["selector"] for item in raw["email_auth"]["dkim"]], ["default"])
        self.assertEqual(raw["crt"]["names_total"], 3)
        self.assertEqual(raw["crt"]["wildcards"], ["example.com"])
        self.assertEqual(raw["rdap"]["registrar"], "Example Registrar, Inc.")
        self.assertEqual(raw["rdap"]["registrar_id"], "376")
        self.assertEqual(raw["rdap"]["nameservers"], ["a.iana-servers.net", "b.iana-servers.net"])
        self.assertTrue(raw["http_probe"])

        self.assertIn("93.184.216.34", section_text(result, "DNS RECORDS (DoH)"))
        self.assertIn("SPF :: v=spf1 include:_spf.example.com -all", section_text(result, "EMAIL AUTHENTICATION"))
        self.assertIn("DMARC policy :: reject", section_text(result, "EMAIL AUTHENTICATION"))
        self.assertIn("DKIM default ::", section_text(result, "EMAIL AUTHENTICATION"))
        self.assertIn("www.example.com", section_text(result, "SUBDOMAINS (crt.sh)"))
        self.assertIn("Example Registrar, Inc.", section_text(result, "REGISTRATION (RDAP)"))
        self.assertIn("Contact :: mailto:security@example.com", section_text(result, "SECURITY.TXT (active GET)"))
        self.assertIn("Sitemap :: https://example.com/sitemap.xml", section_text(result, "ROBOTS.TXT (active GET)"))
        self.assertEqual(
            [call["url"] for call in http.calls_for("example.com/.well-known")],
            ["https://example.com/.well-known/security.txt"],
        )
        self.assertEqual(
            [call["url"] for call in http.calls_for("example.com/robots")],
            ["https://example.com/robots.txt"],
        )

    def test_http_probe_can_be_disabled(self):
        http = make_http()
        result = self.run_module(http, options={"http_probe": False})
        self.assertEqual(result.status, "ok")
        self.assertFalse(result.raw["http_probe"])
        self.assertFalse(any("security.txt" in url or "robots.txt" in url for url in http.urls))
        self.assertIn("Skipped: option http_probe=false.", section_text(result, "SECURITY.TXT (active GET)"))
        self.assertIn("Skipped: option http_probe=false.", section_text(result, "ROBOTS.TXT (active GET)"))
        self.assertNotIn(("email", "security@example.com", "security.txt (active GET)"), finding_tuples(result))

    def test_incomplete_dns_and_crt_still_produce_structured_results(self):
        # crt.sh returns HTML (a common rate-limit page); RDAP returns 500; DNS mostly works.
        http = FakeHttp(
            json_routes=[("rdap.org/domain/example.com", HttpError("HTTP 500", status=500))],
            text_routes=[("crt.sh/?q=", "<html>crt.sh rate limit</html>")],
            json_default=doh_default,
            text_default=HttpError("no text fixture", status=404),
        )
        # Disable the active probes so a missing text fixture is not an extra failure.
        result = self.run_module(http, options={"http_probe": False})
        self.assertEqual(result.status, "partial")
        errors = "\n".join(result.errors)
        self.assertIn("crt.sh", errors)
        self.assertIn("HTML response", errors)
        self.assertIn("RDAP", errors)
        self.assertIn("Query failed", section_text(result, "SUBDOMAINS (crt.sh)"))
        self.assertIn("Lookup failed", section_text(result, "REGISTRATION (RDAP)"))
        # DNS-derived findings are still reported.
        self.assertIn(("ip", "93.184.216.34", "DNS-over-HTTPS"), finding_tuples(result))

    def test_all_sources_failing_is_partial_and_never_raises(self):
        http = FakeHttp(
            json_default=HttpError("HTTP 500", status=500),
            text_default=HttpError("HTTP 500", status=500),
        )
        result = self.run_module(http, options={"http_probe": False})
        self.assertEqual(result.status, "partial")
        self.assertTrue(result.errors)
        self.assertEqual(result.findings, [
            finding for finding in result.findings
            if finding.source == "target validation" and finding.etype == "domain"
        ])
        self.assertEqual(result.raw["dns_failed_types"], list(domain_module.DNS_TYPES))

    def test_invalid_domain_fails(self):
        for target in ("localhost", "not a domain", "../etc/passwd", ""):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target=target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_pure_parsers(self):
        spf = domain_module.parse_spf("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com -all")
        self.assertEqual(spf["ip4"], ["192.0.2.0/24"])
        self.assertEqual(spf["includes"], ["_spf.example.com"])
        self.assertEqual(spf["all"], "-all")
        tags = domain_module.parse_dmarc("v=DMARC1; p=quarantine; sp=reject")
        self.assertEqual(tags["p"], "quarantine")
        self.assertEqual(tags["sp"], "reject")
        self.assertEqual(domain_module.parse_mx(["20 mail2.example.com.", "10 mail.example.com."]),
                         [(10, "mail.example.com"), (20, "mail2.example.com")])
        caa = domain_module.parse_caa(['0 issue "letsencrypt.org"'])
        self.assertEqual(caa, [{"flag": "0", "tag": "issue", "value": "letsencrypt.org"}])
        self.assertTrue(domain_module.is_dkim_record("v=DKIM1; k=rsa; p=abc"))
        self.assertTrue(domain_module.is_dkim_record("k=rsa; p=abc"))
        self.assertFalse(domain_module.is_dkim_record("some other txt"))
        fields = domain_module.parse_security_txt(SECURITY_TXT)
        self.assertEqual(fields["contact"], ["mailto:security@example.com", "https://example.com/security"])
        robots = domain_module.parse_robots(ROBOTS)
        self.assertEqual(robots["sitemap"], ["https://example.com/sitemap.xml"])
        self.assertEqual(robots["disallow"], ["/admin"])
        entries = domain_module.parse_crt_json(json.dumps(CRT_ENTRIES))
        self.assertEqual(len(entries), 3)
        with self.assertRaises(ValueError):
            domain_module.parse_crt_json("<html>rate limited</html>")
        with self.assertRaises(ValueError):
            domain_module.parse_crt_json("")
        ct = domain_module.extract_ct(entries, scope="example.com")
        self.assertEqual(ct["names"], ["api.example.com", "example.com", "www.example.com"])
        self.assertEqual(ct["wildcards"], ["example.com"])
        rdap = domain_module.parse_rdap_domain(RDAP)
        self.assertEqual(rdap["name"], "EXAMPLE.COM")
        self.assertEqual(rdap["registrar"], "Example Registrar, Inc.")
        self.assertEqual(rdap["registrar_id"], "376")
        self.assertEqual(rdap["events"]["registration"], "1995-08-14T04:00:00Z")
        self.assertEqual(rdap["nameservers"], ["a.iana-servers.net", "b.iana-servers.net"])
        self.assertTrue(domain_module.is_redacted("REDACTED FOR PRIVACY"))
        self.assertFalse(domain_module.is_redacted("Example Registrar, Inc."))
        self.assertEqual(domain_module.txt_value('"v=spf1 -all"'), "v=spf1 -all")


if __name__ == "__main__":
    unittest.main()
