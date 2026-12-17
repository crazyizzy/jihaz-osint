"""Fixture tests for jihaz.modules.image (URL validation and encoded pivots)."""
from __future__ import annotations

import unittest
from urllib.parse import quote

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import image as image_module

URL = "https://cdn.example.com/photos/cat.jpg?size=large&v=2"


class ImageModuleTests(unittest.TestCase):
    def run_module(self, target, options=None):
        http = FakeHttp()
        ctx = make_ctx(http, make_config())
        result = image_module.MODULE.run(ctx, target, options)
        self.http = http
        return result

    def test_valid_image_url_builds_encoded_pivots_without_fetching(self):
        result = self.run_module(URL)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(self.http.calls, [])  # the image and the pivot services are never contacted
        findings = finding_tuples(result)
        self.assertIn(("url", URL, "image URL (validated input)"), findings)
        self.assertIn(("domain", "cdn.example.com", "image URL (validated input)"), findings)
        self.assertEqual(result.raw["filename"], "cat.jpg")
        self.assertEqual(result.raw["extension"], ".jpg")
        self.assertEqual(result.raw["host"], "cdn.example.com")
        self.assertEqual(result.raw["url"], URL)
        self.assertEqual(set(result.raw["pivots"]), {
            "Google Lens", "Yandex Images", "TinEye", "Bing Visual Search", "SauceNAO",
        })
        encoded = quote(URL)
        self.assertEqual(result.raw["pivots"]["Google Lens"], f"https://lens.google.com/uploadbyurl?url={encoded}")
        self.assertEqual(result.raw["pivots"]["Yandex Images"],
                         f"https://yandex.com/images/search?rpt=imageview&url={encoded}")
        self.assertEqual(result.raw["pivots"]["TinEye"], f"https://tineye.com/search?url={encoded}")
        self.assertEqual(result.raw["pivots"]["SauceNAO"], f"https://saucenao.com/search.php?url={encoded}")
        # The query string inside the target URL must be encoded, not leak as extra pivot params.
        for link in result.raw["pivots"].values():
            self.assertIn("cat.jpg%3Fsize%3Dlarge%26v%3D2", link)
            self.assertNotIn("&v=2", link)
        for name, link in result.raw["pivots"].items():
            self.assertIn(("pivot", link, "reverse-image pivot"), findings)
        self.assertIn(URL, section_text(result, "IMAGE URL"))
        self.assertIn("NOT fetched, downloaded, or uploaded", section_text(result, "IMAGE URL"))
        self.assertIn("REVERSE IMAGE PIVOTS", result.sections)
        self.assertIn("NEXT STEPS", result.sections)

    def test_ip_host_and_missing_extension(self):
        ip_result = self.run_module("http://93.184.216.34/pic.png")
        self.assertEqual(ip_result.status, "ok")
        findings = finding_tuples(ip_result)
        self.assertIn(("ip", "93.184.216.34", "image URL (validated input)"), findings)
        self.assertEqual(ip_result.raw["host"], "93.184.216.34")
        self.assertIn("Scheme: http", section_text(ip_result, "IMAGE URL"))

        no_ext = self.run_module("https://example.com/image?id=1")
        self.assertEqual(no_ext.status, "ok")
        self.assertEqual(no_ext.raw["extension"], "")
        self.assertIn("heuristic only", section_text(no_ext, "IMAGE URL"))
        self.assertEqual(len(no_ext.raw["pivots"]), 5)

    def test_invalid_urls_fail(self):
        for target in (
            "", None, "not a url", "https://", "ftp://example.com/a.jpg",
            "https://example.com/pic.jpg with space", "https://user:pass@example.com/a.jpg",
            "https://example.com:99999/a.jpg", "javascript:alert(1)",
        ):
            with self.subTest(target=target):
                result = self.run_module(target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_build_pivots_encodes_special_characters(self):
        url = "https://example.com/a b.jpg"
        pivots = dict(image_module.build_pivots(url))
        self.assertEqual(len(pivots), 5)
        self.assertIn("a%20b.jpg", pivots["Google Lens"])
        # Bing uses strict encoding, so even slashes are escaped in its embedded query value.
        self.assertIn(quote(url, safe=""), pivots["Bing Visual Search"])
        self.assertEqual(pivots["Bing Visual Search"].count("q=imgurl:"), 1)

    def test_validate_image_url_helper(self):
        clean, host, is_ip = image_module.validate_image_url(URL)
        self.assertEqual(clean, URL)
        self.assertEqual(host, "cdn.example.com")
        self.assertFalse(is_ip)
        _clean, host, is_ip = image_module.validate_image_url("http://93.184.216.34/pic.png")
        self.assertEqual(host, "93.184.216.34")
        self.assertTrue(is_ip)
        with self.assertRaises(ValueError):
            image_module.validate_image_url("https://user:pass@example.com/a.jpg")


if __name__ == "__main__":
    unittest.main()
