"""Fixture tests for jihaz.modules.headers (offline email-header parsing)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import headers as headers_module

RAW_HEADERS = (
    "Received: from mail.example.com (mail.example.com [93.184.216.34])\r\n"
    "\tby mx.google.com with ESMTPS id abc123\r\n"
    "\tfor <alice@example.com>; Mon, 01 Jan 2024 12:00:00 +0000\r\n"
    "Received: from internal.local (internal.local [10.0.0.5])\r\n"
    "\tby mail.example.com with ESMTP id def456;\r\n"
    "\tMon, 01 Jan 2024 11:59:00 +0000\r\n"
    "Authentication-Results: mx.google.com;\r\n"
    "\tspf=pass smtp.mailfrom=example.com;\r\n"
    "\tdkim=pass header.d=example.com;\r\n"
    "\tdmarc=pass header.from=example.com\r\n"
    "Received-SPF: pass (google.com: domain of alice@example.com designates 93.184.216.34 as permitted sender) client-ip=93.184.216.34;\r\n"
    "From: Alice Example <alice@example.com>\r\n"
    "To: Bob <bob@example.org>\r\n"
    "Return-Path: <bounce@example.com>\r\n"
    "Subject: Hello from the test fixture\r\n"
    "Date: Mon, 01 Jan 2024 12:00:00 +0000\r\n"
    "Message-ID: <abc123@mail.example.com>\r\n"
    "X-Mailer: TestMailer 1.0\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "This body must be ignored. It mentions 8.8.8.8 which must not be extracted.\r\n"
    "X-Fake-Header: should-not-parse\r\n"
)


class HeadersFixtureTests(unittest.TestCase):
    def run_module(self, target="", options=None, config=None):
        ctx = make_ctx(FakeHttp(), config or make_config())
        return headers_module.MODULE.run(ctx, target, options)

    def test_full_header_analysis(self):
        result = self.run_module(options={"raw_headers": RAW_HEADERS})
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        raw = result.raw
        self.assertEqual(raw["header_count"], 12)  # blank line separates body
        self.assertEqual(len(raw["received_hops"]), 2)
        self.assertEqual(raw["message_id"], "abc123@mail.example.com")
        self.assertEqual(raw["date_utc"], "2024-01-01T12:00:00Z")
        self.assertEqual(raw["public_ips"], ["93.184.216.34"])
        self.assertEqual(raw["non_public_ips"], ["10.0.0.5"])

        # Hops are reported chronologically: the bottom-most Received header is HOP 1.
        hops = raw["received_hops"]
        self.assertEqual(hops[0]["from"], "internal.local")
        self.assertEqual(hops[0]["by"], "mail.example.com")
        self.assertEqual(hops[1]["from"], "mail.example.com")
        self.assertEqual(hops[1]["by"], "mx.google.com")
        self.assertEqual(hops[1]["helo"], "")
        self.assertIn("93.184.216.34", hops[1]["public_ips"])
        self.assertIn("10.0.0.5", hops[0]["ips"])
        hop_section = section_text(result, "RECEIVED HOPS (CHRONOLOGICAL)")
        self.assertIn("HOP 1: from internal.local", hop_section)
        self.assertIn("93.184.216.34 (public)", hop_section)
        self.assertIn("10.0.0.5 (internal)", hop_section)
        self.assertLess(hop_section.index("HOP 1:"), hop_section.index("HOP 2:"))

        # Private IPs are shown for context but never emitted as findings.
        findings = finding_tuples(result)
        self.assertIn(("ip", "93.184.216.34", "email-header"), findings)
        self.assertNotIn(("ip", "10.0.0.5", "email-header"), findings)
        self.assertNotIn(("ip", "8.8.8.8", "email-header"), findings)  # body ignored
        self.assertIn(("email", "alice@example.com", "email-header"), findings)
        self.assertIn(("email", "bob@example.org", "email-header"), findings)
        self.assertIn(("email_header", "abc123@mail.example.com", "email-header"), findings)
        self.assertFalse(any(f[0] == "ip" and f[1] == "10.0.0.5" for f in findings))

        # Authentication results are parsed and summarised.
        self.assertEqual(
            raw["auth_results"],
            ["spf=pass", "dkim=pass", "dmarc=pass", "spf=pass (Received-SPF)"],
        )
        auth_section = section_text(result, "AUTHENTICATION RESULTS")
        self.assertIn("spf=pass", auth_section)
        self.assertIn("dkim=pass", auth_section)
        self.assertIn("dmarc=pass", auth_section)
        self.assertIn("received-spf: pass", auth_section.lower())

        # Header-derived sections carry identity/routing info; body is ignored.
        self.assertIn("Hello from the test fixture", section_text(result, "SUMMARY"))
        self.assertIn("TestMailer 1.0", section_text(result, "IDENTITY & ROUTING HEADERS"))
        self.assertNotIn("X-Fake-Header", "\n".join(section_text(result, n) for n in result.sections))
        self.assertNotIn("8.8.8.8", hop_section)

    def test_target_can_be_pasted_header_text(self):
        # Regression: pasted target text must keep its line structure (strip ANSI only).
        result = self.run_module(target=RAW_HEADERS)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.target, "email headers (pasted text)")
        self.assertEqual(len(result.raw["received_hops"]), 2)

    def test_target_can_be_eml_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.eml"
            path.write_text(RAW_HEADERS, encoding="utf-8")
            result = self.run_module(target=str(path))
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["source"], "sample.eml")
        self.assertEqual(result.raw["message_id"], "abc123@mail.example.com")

    def test_failure_paths(self):
        for target, options in (
            ("", None),
            ("not-a-header-line-without-colon", None),
            ("/nonexistent/jihaz/message.eml", None),
            ("", {"path": "/nonexistent/jihaz/message.eml"}),
            ("", {"raw_headers": "just some text\nwithout any header fields"}),
        ):
            with self.subTest(target=target, options=options):
                result = self.run_module(target=target, options=options)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_parse_received_filters_private_ips(self):
        parsed = headers_module.parse_received(
            "from mx.example.com ([2001:4860:4860::8888]) by internal.local ([10.0.0.1]) "
            "with ESMTPS (TLS1.3) (Exim) (envelope-from <x@example.com>); Mon, 01 Jan 2024 00:00:00 +0000"
        )
        self.assertEqual(parsed["from"], "mx.example.com")
        self.assertEqual(parsed["by"], "internal.local")
        self.assertIn("2001:4860:4860::8888", parsed["public_ips"])
        self.assertIn("10.0.0.1", parsed["ips"])
        self.assertNotIn("10.0.0.1", parsed["public_ips"])
        self.assertEqual(parsed["with"], "ESMTPS")

    def test_parse_helpers(self):
        parsed = headers_module.parse_auth_results(
            "mx.example.com; spf=pass smtp.mailfrom=example.com; dkim=fail (bad signature) header.d=example.com"
        )
        self.assertEqual(
            [(item["method"], item["result"]) for item in parsed],
            [("spf", "pass"), ("dkim", "fail")],
        )
        self.assertIn("bad signature", parsed[1]["detail"])
        spf = headers_module.parse_received_spf(
            "pass (google.com: domain designates 93.184.216.34) client-ip=93.184.216.34; envelope-from=bounce@example.com; helo=mail.example.com;"
        )
        self.assertEqual(spf["result"], "pass")
        self.assertEqual(spf["client_ip"], "93.184.216.34")
        self.assertEqual(spf["envelope_from"], "bounce@example.com")
        self.assertEqual(spf["helo"], "mail.example.com")
        self.assertEqual(headers_module.parse_message_id("<id@example.com>"), "id@example.com")
        self.assertEqual(headers_module.message_id_domain("id@example.com"), "example.com")
        self.assertEqual(headers_module.parse_date_header("Mon, 01 Jan 2024 12:00:00 +0000"), "2024-01-01T12:00:00Z")
        self.assertEqual(headers_module.parse_date_header("not a date"), "")
        self.assertEqual(headers_module.extract_emails("Alice <alice@example.com>, bob@example.org"), ["alice@example.com", "bob@example.org"])
        self.assertTrue(headers_module.looks_like_path("../message.eml"))
        self.assertTrue(headers_module.looks_like_path("/tmp/message.txt"))
        self.assertFalse(headers_module.looks_like_path("Received: from x"))


if __name__ == "__main__":
    unittest.main()
