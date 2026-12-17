"""Fixture tests for jihaz.modules.ip (ipwho/ipapi, InternetDB, RDAP, PTR, keys)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import ip as ip_module
from jihaz.net import HttpError

IP = "8.8.8.8"

IPWHO = {
    "success": True,
    "ip": IP,
    "type": "IPv4",
    "city": "Ashburn",
    "region": "Virginia",
    "country": "United States",
    "country_code": "US",
    "latitude": 39.03,
    "longitude": -77.5,
    "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC", "domain": "google.com"},
    "timezone": {"id": "America/New_York"},
}

IPAPI = {
    "ip": IP,
    "city": "Mountain View",
    "region": "California",
    "country_name": "United States",
    "country_code": "US",
    "latitude": 37.4,
    "longitude": -122.1,
    "asn": "AS15169",
    "org": "Google LLC",
    "timezone": "America/Los_Angeles",
}

INTERNETDB = {
    "ip": IP,
    "ports": [53, 443],
    "hostnames": ["dns.google"],
    "cpes": ["cpe:/a:example:dns:1.0"],
    "vulns": ["CVE-2021-1234"],
    "tags": ["dns"],
}

RDAP = {
    "handle": "NET-8-8-8-0-1",
    "name": "GOOGLE",
    "startAddress": "8.8.8.0",
    "endAddress": "8.8.8.255",
    "type": "DIRECT ALLOCATION",
    "country": "US",
    "status": ["active"],
    "parentHandle": "NET-8-0-0-0-0",
    "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
    "entities": [
        {"roles": ["registrant"], "handle": "GOGL", "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]]}
    ],
}

PTR_OK = {"Answer": [{"data": "dns.google."}]}

ABUSE = {
    "data": {
        "abuseConfidenceScore": 95,
        "totalReports": 10,
        "numDistinctUsers": 5,
        "lastReportedAt": "2024-01-01T00:00:00+00:00",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example ISP",
        "domain": "example.net",
        "countryCode": "US",
        "isTor": False,
        "isWhitelisted": False,
        "isPublic": True,
    }
}

VIRUSTOTAL = {
    "data": {
        "attributes": {
            "last_analysis_stats": {"malicious": 12, "suspicious": 0, "harmless": 60, "undetected": 5, "timeout": 0},
            "total_votes": {"harmless": 10, "malicious": 2},
            "reputation": -5,
            "as_owner": "Google LLC",
            "asn": 15169,
            "network": "8.8.8.0/24",
            "country": "US",
            "regional_internet_registry": "ARIN",
            "tags": ["dns"],
            "last_analysis_date": 1_700_000_000,
            "last_modification_date": 1_700_000_001,
        }
    }
}


class IPFixtureTests(unittest.TestCase):
    def routes(self, *, geo=IPWHO, internetdb=INTERNETDB, rdap=RDAP, ptr=PTR_OK):
        items = []
        if isinstance(geo, BaseException):
            items.append((f"https://ipwho.is/{IP}", geo))
        elif geo is not None:
            items.append((f"https://ipwho.is/{IP}", geo))
        else:
            items.append((f"https://ipwho.is/{IP}", IPAPI))
        items.append((f"https://internetdb.shodan.io/{IP}", internetdb))
        items.append((f"https://rdap.org/ip/{IP}", rdap))
        items.append((f"dns.google/resolve?name=8.8.8.8.in-addr.arpa&type=PTR", ptr))
        return items

    def run_module(self, http, target=IP, options=None, **config_overrides):
        ctx = make_ctx(http, make_config(**config_overrides))
        return ip_module.MODULE.run(ctx, target, options)

    def test_public_ip_enrichment(self):
        http = FakeHttp(json_routes=self.routes(), json_default=HttpError("HTTP 500", status=500))
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.target, IP)
        self.assertEqual(result.risk, "low")  # one CVE listed by InternetDB

        findings = finding_tuples(result)
        expected = {
            ("ip", IP, "target validation"),
            ("asn", "AS15169", "ipwho.is (geolocation)"),
            ("org", "Google LLC", "ipwho.is (geolocation)"),
            ("domain", "google.com", "ipwho.is (geolocation)"),
            ("location", "Ashburn, Virginia, United States", "ipwho.is (geolocation)"),
            ("coordinate", "39.03, -77.5", "ipwho.is (geolocation)"),
            ("port", "53", "Shodan InternetDB"),
            ("port", "443", "Shodan InternetDB"),
            ("host", "dns.google", "Shodan InternetDB"),
            ("service", "cpe:/a:example:dns:1.0", "Shodan InternetDB"),
            ("cve", "CVE-2021-1234", "Shodan InternetDB"),
            ("cidr", "8.8.8.0/24", "RDAP"),
            ("org", "GOOGLE", "RDAP"),
            ("location", "US", "RDAP"),
            ("org", "Google LLC", "RDAP"),
            ("host", "dns.google", "DNS-over-HTTPS (PTR)"),
        }
        self.assertFalse(expected - findings, f"missing: {expected - findings}")

        raw = result.raw
        self.assertEqual(raw["geo"]["source"], "ipwho.is")
        self.assertEqual(raw["internetdb"]["ports"], [53, 443])
        self.assertEqual(raw["internetdb"]["cve_count"], 1)
        self.assertEqual(raw["rdap"]["cidrs"], ["8.8.8.0/24"])
        self.assertEqual(raw["ptr"], ["dns.google"])
        self.assertEqual(raw["abuseipdb"], {"skipped": True})
        self.assertEqual(raw["virustotal"], {"skipped": True})

        self.assertIn("Ports :: 53, 443", section_text(result, "SHODAN INTERNETDB"))
        self.assertIn("CVE-2021-1234", section_text(result, "SHODAN INTERNETDB"))
        self.assertIn("AS15169", section_text(result, "GEOLOCATION / ASN"))
        self.assertIn("CIDR blocks :: 8.8.8.0/24", section_text(result, "RDAP (IP NETBLOCK)"))
        self.assertIn("PTR :: dns.google", section_text(result, "REVERSE DNS (PTR)"))
        self.assertIn("no API key configured", section_text(result, "ABUSEIPDB"))
        self.assertIn("Skipped: no API key configured", section_text(result, "VIRUSTOTAL"))
        self.assertIn("INTERNETDB :: 1 CVE(s)", section_text(result, "RISK INDICATORS"))
        self.assertFalse(any("abuseipdb.com" in url or "virustotal.com" in url for url in http.urls))

    def test_geo_falls_back_from_ipwho_to_ipapi(self):
        routes = self.routes(geo=HttpError("HTTP 500", status=500))
        routes.insert(1, (f"https://ipapi.co/{IP}/json/", IPAPI))
        result = self.run_module(FakeHttp(json_routes=routes, json_default=HttpError("x", status=500)))
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["geo"]["source"], "ipapi.co")
        self.assertIn(("org", "Google LLC", "ipapi.co (geolocation)"), finding_tuples(result))
        self.assertIn(("asn", "AS15169", "ipapi.co (geolocation)"), finding_tuples(result))
        self.assertIn("Source :: ipapi.co", section_text(result, "GEOLOCATION / ASN"))
        self.assertIn("ipapi.co", result.raw["geo"]["source"])

    def test_all_public_sources_failing_is_partial(self):
        http = FakeHttp(json_default=HttpError("HTTP 500", status=500))
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        errors = "\n".join(result.errors)
        self.assertIn("Geolocation/ASN", errors)
        self.assertIn("Shodan InternetDB", errors)
        self.assertIn("RDAP", errors)
        self.assertIn("Reverse DNS (PTR)", errors)
        self.assertIn(("ip", IP, "target validation"), finding_tuples(result))

    def test_keyed_sources_raise_risk_when_configured(self):
        routes = self.routes() + [
            ("api.abuseipdb.com/api/v2/check", ABUSE),
            ("virustotal.com/api/v3/ip_addresses", VIRUSTOTAL),
        ]
        http = FakeHttp(json_routes=routes, json_default=HttpError("x", status=500))
        result = self.run_module(http, abuseipdb_api_key="abuse_key", virustotal_api_key="vt_key")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.risk, "high")
        findings = finding_tuples(result)
        self.assertIn(("org", "Example ISP", "AbuseIPDB"), findings)
        self.assertIn(("org", "Google LLC", "VirusTotal"), findings)
        self.assertIn(("asn", "AS15169", "VirusTotal"), findings)
        self.assertIn(("cidr", "8.8.8.0/24", "VirusTotal"), findings)
        abuse_call = http.calls_for("abuseipdb.com")[0]
        self.assertEqual(abuse_call["kwargs"]["headers"]["Key"], "abuse_key")
        vt_call = http.calls_for("virustotal.com")[0]
        self.assertEqual(vt_call["kwargs"]["headers"]["x-apikey"], "vt_key")
        self.assertEqual(result.raw["abuseipdb"]["score"], 95)
        self.assertEqual(result.raw["virustotal"]["malicious"], 12)
        self.assertIn("ABUSEIPDB :: abuse confidence score 95/100", section_text(result, "RISK INDICATORS"))
        self.assertIn("VIRUSTOTAL :: malicious tags=12", section_text(result, "RISK INDICATORS"))

    def test_keyed_source_rate_limits_are_errors_not_crashes(self):
        routes = self.routes() + [
            ("api.abuseipdb.com/api/v2/check", HttpError("HTTP 429", status=429)),
            ("virustotal.com/api/v3/ip_addresses", HttpError("HTTP 403", status=403)),
        ]
        result = self.run_module(
            FakeHttp(json_routes=routes), abuseipdb_api_key="k", virustotal_api_key="k2"
        )
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("AbuseIPDB: rate limit" in error for error in result.errors))
        self.assertTrue(any("VirusTotal: authentication failed" in error for error in result.errors))

    def test_invalid_ip_fails(self):
        for target in ("999.1.1.1", "not-an-ip", ""):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target=target)
                self.assertEqual(result.status, "failed")
                self.assertEqual(result.findings, [])

    def test_private_ip_is_flagged_in_target_section(self):
        result = self.run_module(
            FakeHttp(json_default=HttpError("x", status=500)), target="10.0.0.1"
        )
        self.assertEqual(result.status, "partial")
        self.assertIn("Scope :: non-public", section_text(result, "TARGET"))

    def test_pure_parsers(self):
        parsed = ip_module.parse_geo("ipwho.is", IPWHO)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["fields"]["asn"], "AS15169")
        self.assertEqual(parsed["fields"]["org"], "Google LLC")
        self.assertEqual(ip_module.parse_geo("ipapi.co", IPAPI)["fields"]["asn"], "AS15169")
        failed = ip_module.parse_geo("ipwho.is", {"success": False, "message": "invalid query"})
        self.assertFalse(failed["ok"])
        db = ip_module.parse_internetdb(INTERNETDB)
        self.assertEqual(db["ports"], [53, 443])
        self.assertEqual(db["cve_count"], 1)
        rdap = ip_module.parse_rdap_ip(RDAP)
        self.assertEqual(rdap["cidrs"], ["8.8.8.0/24"])
        self.assertEqual(rdap["name"], "GOOGLE")
        abuse = ip_module.parse_abuseipdb(ABUSE)
        self.assertEqual(abuse["score"], 95)
        self.assertFalse(abuse["is_tor"])
        vt = ip_module.parse_virustotal(VIRUSTOTAL)
        self.assertEqual(vt["malicious"], 12)
        self.assertEqual(vt["asn"], "AS15169")
        with self.assertRaises(ValueError):
            ip_module.parse_internetdb("not a dict")
        with self.assertRaises(ValueError):
            ip_module.parse_virustotal({"error": "bad"})
        self.assertEqual(ip_module.format_epoch(1_700_000_000), "2023-11-14T22:13:20+00:00")
        self.assertEqual(ip_module.format_epoch(0), "")


if __name__ == "__main__":
    unittest.main()
