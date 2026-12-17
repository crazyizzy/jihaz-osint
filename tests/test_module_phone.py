"""Fixture tests for jihaz.modules.phone (offline libphonenumber metadata)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import phone as phone_module

try:  # Optional dependency; skip the fixture tests gracefully when absent.
    import phonenumbers  # noqa: F401

    HAVE_PHONENUMBERS = True
except ImportError:  # pragma: no cover - depends on environment
    HAVE_PHONENUMBERS = False


class PhoneModuleTests(unittest.TestCase):
    def run_module(self, target, options=None):
        ctx = make_ctx(FakeHttp(), make_config())
        return phone_module.MODULE.run(ctx, target, options)

    @unittest.skipUnless(HAVE_PHONENUMBERS, "phonenumbers is not installed")
    def test_valid_e164_number(self):
        result = self.run_module("+14155552671")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertTrue(result.raw["valid"])
        self.assertTrue(result.raw["possible"])
        self.assertEqual(result.raw["e164"], "+14155552671")
        self.assertEqual(result.raw["country_code"], 1)
        self.assertEqual(result.raw["region"], "US")
        self.assertEqual(result.raw["input"], "+14155552671")
        findings = finding_tuples(result)
        self.assertIn(("phone", "+14155552671", "phonenumbers metadata"), findings)
        self.assertIn("E.164: +14155552671", section_text(result, "NUMBER"))
        self.assertIn("Valid number (allocation metadata check): yes", section_text(result, "VALIDATION"))
        self.assertIn("Region code: US", section_text(result, "GEOGRAPHY & CARRIER (APPROXIMATE)"))
        self.assertIn("Line type:", section_text(result, "LINE TYPE"))
        self.assertIn("wa.me/14155552671", section_text(result, "PIVOT LINKS (NOT QUERIED)"))
        self.assertIn("t.me/+14155552671", section_text(result, "PIVOT LINKS (NOT QUERIED)"))

    @unittest.skipUnless(HAVE_PHONENUMBERS, "phonenumbers is not installed")
    def test_region_option_parses_national_format(self):
        result = self.run_module("4155552671", {"region": "us"})
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["e164"], "+14155552671")
        self.assertTrue(result.raw["valid"])
        self.assertEqual(result.raw["region_option"], "US")

    @unittest.skipUnless(HAVE_PHONENUMBERS, "phonenumbers is not installed")
    def test_invalid_number_parses_but_is_marked_invalid(self):
        result = self.run_module("+1415555267")
        self.assertEqual(result.status, "ok")
        self.assertFalse(result.raw["valid"])
        self.assertEqual(result.raw["e164"], "+1415555267")
        finding = [f for f in result.findings if f.etype == "phone"][0]
        self.assertEqual(finding.confidence, "low")
        self.assertIn("valid=false", finding.detail)
        self.assertIn("not valid", section_text(result, "VALIDATION"))

    @unittest.skipUnless(HAVE_PHONENUMBERS, "phonenumbers is not installed")
    def test_invalid_region_and_missing_region_fail(self):
        bad_region = self.run_module("4155552671", {"region": "ZZ"})
        self.assertEqual(bad_region.status, "failed")
        self.assertIn("invalid default region", bad_region.errors[0])
        no_region = self.run_module("4155552671")
        self.assertEqual(no_region.status, "failed")
        self.assertIn("region option", no_region.errors[0])
        bad_language = self.run_module("+14155552671", {"language": "english"})
        self.assertEqual(bad_language.status, "failed")
        self.assertIn("invalid language code", bad_language.errors[0])

    def test_garbage_target_fails(self):
        result = self.run_module("not-a-phone")
        self.assertEqual(result.status, "failed")
        self.assertTrue(result.errors)
        self.assertEqual(result.findings, [])

    def test_normalize_region_and_language_helpers(self):
        self.assertEqual(phone_module.normalize_language(None), "en")
        self.assertEqual(phone_module.normalize_language("PT_br"), "pt-br")
        with self.assertRaises(ValueError):
            phone_module.normalize_language("english!")

    @unittest.skipUnless(HAVE_PHONENUMBERS, "phonenumbers is not installed")
    def test_parse_phone_number_helper(self):
        number = phone_module.parse_phone_number("+442071838750")
        self.assertEqual(number.country_code, 44)
        with self.assertRaises(ValueError):
            phone_module.parse_phone_number("definitely not a phone")
        # The module never uses the network; the FakeHttp has no routes.
        self.assertEqual(phone_module.MODULE.key, "phone")


if __name__ == "__main__":
    unittest.main()
