"""Fixture tests for jihaz.modules.email (DoH, Gravatar, XposedOrNot, HIBP mocked)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import email as email_module
from jihaz.net import HttpError

EMAIL = "alice@example.com"
DIGEST = email_module.gravatar_hash(EMAIL)

SPF_DATA = '"v=spf1 include:_spf.example.com ip4:192.0.2.0/24 ~all"'
DMARC_DATA = '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'
GRAVATAR_PAYLOAD = {
    "entry": [
        {
            "requestHash": DIGEST,
            "profileUrl": "https://gravatar.com/alice",
            "displayName": "Alice Example",
            "preferredUsername": "alice",
            "currentLocation": "Example City",
            "company": "Example Org",
            "accounts": [
                {"shortname": "github", "username": "alice", "url": "https://github.com/alice",
                 "verified": True, "display": "alice"},
            ],
            "emails": [{"value": EMAIL, "primary": True}],
            "urls": [{"value": "https://alice.example.net", "title": "Blog"}],
        }
    ]
}


class EmailFixtureTests(unittest.TestCase):
    def default_routes(self):
        return [
            ("dns.google/resolve?name=example.com&type=MX", {
                "Answer": [
                    {"data": "20 mail2.example.com."},
                    {"data": "10 mail.example.com."},
                ],
            }),
            ("dns.google/resolve?name=example.com&type=TXT", {"Answer": [{"data": SPF_DATA}]}),
            ("dns.google/resolve?name=_dmarc.example.com&type=TXT", {"Answer": [{"data": DMARC_DATA}]}),
            ("secure.gravatar.com/", GRAVATAR_PAYLOAD),
            ("api.xposedornot.com/v1/check-email/", {"breaches": ["BreachTwo", "BreachOne"]}),
        ]

    def run_module(self, http, target=EMAIL, options=None, **config_overrides):
        ctx = make_ctx(http, make_config(**config_overrides))
        return email_module.MODULE.run(ctx, target, options)

    def test_success_path_combines_mx_spf_dmarc_gravatar_and_breaches(self):
        http = FakeHttp(json_routes=self.default_routes())
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.target, EMAIL)

        findings = finding_tuples(result)
        self.assertIn(("email", EMAIL, "target validation"), findings)
        self.assertIn(("domain", "example.com", "target validation"), findings)
        self.assertIn(("host", "mail.example.com", "DNS MX"), findings)
        self.assertIn(("host", "mail2.example.com", "DNS MX"), findings)
        self.assertIn(("breach", "BreachOne", "XposedOrNot"), findings)
        self.assertIn(("breach", "BreachTwo", "XposedOrNot"), findings)
        self.assertIn(("url", "https://gravatar.com/alice", "Gravatar profile"), findings)
        self.assertIn(("org", "Example Org", "Gravatar profile"), findings)
        self.assertNotIn(("email", EMAIL, "Gravatar profile"), findings)  # target email is not re-added

        self.assertEqual(result.raw["mx"], ["mail.example.com", "mail2.example.com"])
        self.assertEqual(result.raw["gravatar_hash"], DIGEST)
        self.assertTrue(result.raw["gravatar_profile"])
        self.assertEqual(result.raw["breaches"]["xposedornot"], ["BreachOne", "BreachTwo"])
        self.assertEqual(result.raw["breaches"]["hibp"], [])

        self.assertIn("v=spf1", section_text(result, "SPF"))
        self.assertIn("p=reject", section_text(result, "DMARC"))
        self.assertIn("MX 10: mail.example.com", section_text(result, "MAIL INFRASTRUCTURE (MX)"))
        self.assertIn("Skipped: no HIBP API key configured", section_text(result, "BREACH STATUS: HIBP (CONFIRMED)"))
        self.assertIn("unverified", section_text(result, "BREACH STATUS: XPOSEDORNOT (UNVERIFIED THIRD-PARTY)").lower())
        # The Gravatar URL must use the MD5 of the normalized email.
        self.assertTrue(http.calls_for(f"secure.gravatar.com/{DIGEST}.json"))
        self.assertFalse(any("haveibeenpwned.com" in url for url in http.urls))

    def test_hibp_used_when_key_configured(self):
        routes = self.default_routes() + [
            ("haveibeenpwned.com/api/v3/breachedaccount/", [
                {"Name": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Email addresses"],
                 "IsVerified": True, "IsSensitive": False},
            ]),
        ]
        http = FakeHttp(json_routes=routes)
        result = self.run_module(http, hibp_api_key="hibp_test_key")
        self.assertEqual(result.status, "ok")
        self.assertIn(("breach", "Adobe", "HIBP"), finding_tuples(result))
        self.assertEqual(result.raw["breaches"]["hibp"], ["Adobe"])
        call = http.calls_for("haveibeenpwned.com")[0]
        self.assertEqual(call["kwargs"]["headers"]["hibp-api-key"], "hibp_test_key")
        self.assertIn("Adobe", section_text(result, "BREACH STATUS: HIBP (CONFIRMED)"))

    def test_hibp_rate_limit_is_an_error_but_continues(self):
        routes = self.default_routes() + [
            ("haveibeenpwned.com/api/v3/breachedaccount/", HttpError("HTTP 429", status=429)),
        ]
        result = self.run_module(FakeHttp(json_routes=routes), hibp_api_key="hibp_test_key")
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("HIBP rate limit" in error for error in result.errors))
        # XposedOrNot results are still collected.
        self.assertIn(("breach", "BreachOne", "XposedOrNot"), finding_tuples(result))

    def test_gravatar_and_xon_404_are_clean_none_results(self):
        routes = [
            ("dns.google/resolve?name=example.com&type=MX", {"Answer": [{"data": "10 mail.example.com."}]}),
            ("dns.google/resolve?name=example.com&type=TXT", {"Answer": [{"data": SPF_DATA}]}),
            ("dns.google/resolve?name=_dmarc.example.com&type=TXT", {"Answer": [{"data": DMARC_DATA}]}),
            ("secure.gravatar.com/", HttpError("HTTP 404", status=404)),
            ("api.xposedornot.com/v1/check-email/", HttpError("HTTP 404", status=404)),
        ]
        result = self.run_module(FakeHttp(json_routes=routes))
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertFalse(result.raw["gravatar_profile"])
        self.assertEqual(result.raw["breaches"], {"hibp": [], "xposedornot": []})
        self.assertIn("No public Gravatar profile", section_text(result, "GRAVATAR PROFILE"))
        self.assertIn("no breach records", section_text(result, "BREACH STATUS: XPOSEDORNOT (UNVERIFIED THIRD-PARTY)"))

    def test_dns_failures_mark_partial_and_keep_going(self):
        http = FakeHttp(json_default=HttpError("HTTP 500", status=500))
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        errors = "\n".join(result.errors)
        self.assertIn("DNS MX lookup failed", errors)
        self.assertIn("DNS TXT/SPF lookup failed", errors)
        self.assertIn("DNS DMARC lookup failed", errors)
        self.assertTrue(result.raw["mx"] == [])
        self.assertIn("MX lookup failed", section_text(result, "MAIL INFRASTRUCTURE (MX)"))

    def test_xon_malformed_payload_is_reported_not_raised(self):
        routes = self.default_routes()
        routes = [(pattern, [] if "xposedornot" in str(pattern) else value) for pattern, value in routes]
        result = self.run_module(FakeHttp(json_routes=routes))
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("XposedOrNot returned unexpected data" in error for error in result.errors))

    def test_options_disable_gravatar_and_breaches(self):
        http = FakeHttp(json_routes=self.default_routes())
        result = self.run_module(http, options={"gravatar": False, "breaches": False})
        self.assertEqual(result.status, "ok")
        self.assertFalse(any("secure.gravatar.com" in url for url in http.urls))
        self.assertFalse(any("xposedornot" in url for url in http.urls))
        self.assertIn("disabled by option", section_text(result, "GRAVATAR PROFILE"))
        self.assertIn("disabled by option", section_text(result, "BREACH STATUS: HIBP (CONFIRMED)"))

    def test_invalid_email_fails(self):
        result = self.run_module(FakeHttp(), target="not-an-email")
        self.assertEqual(result.status, "failed")
        self.assertTrue(result.errors)
        self.assertEqual(result.findings, [])

    def test_parse_helpers(self):
        info = email_module.parse_spf("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com -all")
        self.assertEqual(info["includes"], ["_spf.example.com"])
        self.assertEqual(info["ip4"], ["192.0.2.0/24"])
        self.assertEqual(info["all"], "-all")
        tags = email_module.parse_dmarc("v=DMARC1; p=quarantine; rua=mailto:d@example.com")
        self.assertEqual(tags["p"], "quarantine")
        self.assertEqual(tags["rua"], "mailto:d@example.com")
        self.assertEqual(
            email_module.parse_mx_answers(
                [{"data": "20 mail2.example.com."}, {"data": "10 mail.example.com."}, {"data": "bad"}]
            ),
            [(10, "mail.example.com"), (20, "mail2.example.com")],
        )
        self.assertEqual(email_module.gravatar_hash(" Alice@Example.com "), DIGEST)
        self.assertEqual(
            email_module.parse_xon_breaches({"breaches": ["A", "A", "B"]}), ("found", ["A", "B"])
        )
        self.assertEqual(email_module.parse_xon_breaches({"status": "success"}), ("none", []))
        self.assertEqual(email_module.parse_xon_breaches({"Error": "nope"}), ("none", []))
        self.assertEqual(email_module.parse_xon_breaches({"unexpected": 1}), ("error", []))
        self.assertEqual(
            email_module.parse_hibp_breaches([{"Name": "X", "BreachDate": "2020-01-01"}]),
            [{"name": "X", "extra": "breach_date=2020-01-01"}],
        )
        self.assertIsNone(email_module.parse_gravatar({"entry": []}))
        self.assertIsNone(email_module.parse_gravatar([]))


if __name__ == "__main__":
    unittest.main()
