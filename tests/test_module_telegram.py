"""Fixture tests for jihaz.modules.telegram (t.me public preview + encoded pivots)."""
from __future__ import annotations

import unittest
from urllib.parse import quote

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import telegram as telegram_module
from jihaz.net import HttpError

PREVIEW_HTML = """<!DOCTYPE html>
<html><head>
<title>Telegram: Contact @durov</title>
<meta property="og:title" content="Telegram: Contact @durov">
<meta property="og:description" content="Public fixture description">
<meta property="og:site_name" content="Telegram">
</head><body>
<div class="tgme_page_title"><span>Pavel Durov</span></div>
<div class="tgme_page_extra">@durov</div>
<div class="tgme_page_description">Official fixture description</div>
<img class="tgme_page_photo_image" src="https://cdn.example.net/avatar.jpg">
</body></html>
"""

CHANNEL_HTML = """<!DOCTYPE html>
<html><head><meta property="og:title" content="Durov"></head><body>
<div class="tgme_channel_info_header_title">Durov</div>
<div class="tgme_channel_info_header_username">@durov</div>
<div class="tgme_channel_info_description">Channel fixture description</div>
<div class="tgme_channel_info_counter">
  <span class="counter_value">2.5M</span><span class="counter_type">subscribers</span>
</div>
<div class="tgme_widget_message" data-post="durov/123">
  <time datetime="2024-01-01T12:00:00+00:00"></time>
</div>
<div class="tgme_widget_message" data-post="durov/124">
  <time datetime="2024-01-02T12:00:00+00:00"></time>
</div>
</body></html>
"""

GENERIC_HTML = """<!DOCTYPE html><html><head>
<title>Telegram Messenger</title>
<meta property="og:title" content="Telegram – a new era of messaging">
</head><body><img src="https://telegram.org/img/t_logo.png"></body></html>
"""


class TelegramFixtureTests(unittest.TestCase):
    def run_module(self, http, target="@durov", options=None):
        ctx = make_ctx(http, make_config())
        return telegram_module.MODULE.run(ctx, target, options)

    def test_handle_preview_and_channel_metadata(self):
        http = FakeHttp(
            text_routes=[
                ("https://t.me/s/durov", CHANNEL_HTML),
                ("https://t.me/durov", PREVIEW_HTML),
            ]
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.raw["kind"], "handle")
        self.assertEqual(result.raw["handle"], "durov")
        self.assertEqual(result.raw["preview_status"], "preview")
        self.assertTrue(result.raw["preview_confirmed"])
        self.assertEqual(result.raw["profile_url"], "https://t.me/durov")
        self.assertEqual(result.raw["preview"]["page_title"], "Pavel Durov")
        self.assertEqual(result.raw["preview"]["page_extra"], "@durov")
        self.assertEqual(result.raw["preview"]["avatar"], "https://cdn.example.net/avatar.jpg")
        self.assertEqual(result.raw["channel"]["title"], "Durov")
        self.assertEqual(result.raw["channel"]["username"], "@durov")
        self.assertEqual(
            result.raw["channel"]["counters"], [{"value": "2.5M", "type": "subscribers"}]
        )
        self.assertEqual(len(result.raw["posts"]), 2)
        self.assertEqual(result.raw["posts"][0]["url"], "https://t.me/durov/123")
        self.assertEqual(result.raw["posts"][0]["datetime"], "2024-01-01T12:00:00+00:00")

        findings = finding_tuples(result)
        self.assertIn(("username", "durov", "target validation"), findings)
        self.assertIn(("username", "durov", "Telegram public preview"), findings)
        self.assertIn(("url", "https://t.me/durov", "Telegram public preview"), findings)
        self.assertIn(("url", "https://t.me/s/durov", "Telegram channel preview"), findings)
        self.assertIn("Public preview: preview", section_text(result, "SUMMARY"))
        self.assertIn("Page title: Telegram: Contact @durov", section_text(result, "PUBLIC PREVIEW (t.me)"))
        self.assertIn("Channel title: Durov", section_text(result, "CHANNEL PREVIEW (/s/)"))
        self.assertIn("https://t.me/durov/123", section_text(result, "CHANNEL PREVIEW (/s/)"))
        self.assertIn("Recent posts on preview page (2)", section_text(result, "CHANNEL PREVIEW (/s/)"))
        # The exact preview endpoints were queried; nothing else.
        self.assertEqual(
            sorted(url for url in http.urls if url.startswith("https://t.me/")),
            ["https://t.me/durov", "https://t.me/s/durov"],
        )

    def test_pivots_are_url_encoded(self):
        http = FakeHttp(text_routes=[("https://t.me/durov", PREVIEW_HTML)])
        result = self.run_module(http, target="t.me/durov")
        self.assertEqual(result.raw["handle"], "durov")
        self.assertEqual(result.status, "ok")
        pivots = result.raw["pivots"]
        # Quoted handle phrases and site: queries must be percent-encoded.
        self.assertIn(quote('"durov"', safe=""), pivots["Google (quoted handle)"])
        self.assertIn(quote('"@durov"', safe=""), pivots["Google (quoted @handle)"])
        self.assertIn(quote('site:t.me "durov"', safe=""), pivots["Google (site:t.me + handle)"])
        self.assertNotIn(" ", pivots["DuckDuckGo (quoted handle)"])
        self.assertNotIn('"', pivots["DuckDuckGo (quoted handle)"])
        self.assertEqual(pivots["Telegram profile"], "https://t.me/durov")
        self.assertEqual(pivots["Telegram web preview"], "https://t.me/s/durov")
        section = section_text(result, "PIVOT LINKS (NOT QUERIED)")
        self.assertIn("did not contact them", section)
        # Pivot services themselves must never be fetched.
        self.assertFalse(any("google.com" in url or "tgstat.com" in url for url in http.urls))

    def test_image_url_target_builds_encoded_reverse_image_pivots_only(self):
        image = "https://cdn.example.net/photos/cat.jpg?x=1&y=2"
        http = FakeHttp()
        result = self.run_module(http, target=image)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["kind"], "image")
        self.assertEqual(result.raw["image_url"], image)
        self.assertEqual(http.calls, [])
        encoded = quote(image, safe="")
        pivots = result.raw["pivots"]
        self.assertEqual(pivots["Google Lens"], f"https://lens.google.com/uploadbyurl?url={encoded}")
        self.assertEqual(pivots["Yandex Images"], f"https://yandex.com/images/search?rpt=imageview&url={encoded}")
        self.assertEqual(pivots["TinEye"], f"https://tineye.com/search?url={encoded}")
        self.assertNotIn("?", encoded)
        self.assertNotIn("&", encoded)
        findings = finding_tuples(result)
        self.assertIn(("url", image, "target validation"), findings)
        self.assertEqual(len(result.findings), 1)  # only the validated image URL; pivots live in raw/sections

    def test_no_preview_generic_page_does_not_confirm_handle(self):
        http = FakeHttp(text_routes=[("https://t.me/durov", GENERIC_HTML)])
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["preview_status"], "no_preview")
        self.assertFalse(result.raw["preview_confirmed"])
        findings = finding_tuples(result)
        self.assertNotIn(("username", "durov", "Telegram public preview"), findings)
        self.assertIn(("url", "https://t.me/durov", "Telegram URL pattern"), findings)
        self.assertIn("Not attempted", section_text(result, "CHANNEL PREVIEW (/s/)"))
        self.assertEqual(
            [url for url in http.urls if url.startswith("https://t.me/")], ["https://t.me/durov"]
        )  # /s/ is not fetched without a credible preview

    def test_preview_failure_is_partial_and_no_channel_request(self):
        http = FakeHttp(text_routes=[("https://t.me/durov", HttpError("HTTP 500", status=500))])
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("Telegram public preview fetch failed" in error for error in result.errors))
        self.assertEqual(result.raw["preview_status"], "fetch_failed")
        self.assertIn(("url", "https://t.me/durov", "Telegram URL pattern"), finding_tuples(result))
        self.assertFalse(any("/s/" in url for url in http.urls))
        self.assertTrue(result.raw["pivots"])

    def test_preview_and_channel_options(self):
        http = FakeHttp(
            text_routes=[
                ("https://t.me/s/durov", CHANNEL_HTML),
                ("https://t.me/durov", PREVIEW_HTML),
            ]
        )
        result = self.run_module(http, options={"preview": False, "channel_info": True})
        self.assertEqual(result.status, "ok")
        self.assertEqual(http.calls, [])
        self.assertEqual(result.raw["preview_status"], "disabled")
        self.assertIn("Preview fetch skipped", section_text(result, "PUBLIC PREVIEW (t.me)"))
        self.assertIn("Not attempted", section_text(result, "CHANNEL PREVIEW (/s/)"))
        result2 = self.run_module(
            FakeHttp(text_routes=[("https://t.me/durov", PREVIEW_HTML)]),
            options={"preview": True, "channel_info": False},
        )
        self.assertIn("skipped (channel_info=false)", section_text(result2, "CHANNEL PREVIEW (/s/)"))

    def test_invalid_handles_and_private_links_fail(self):
        for target in ("abc", "durov!", "@bad handle", "t.me/+abc123", "https://t.me/joinchat/xyz", "https://t.me/"):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target=target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_parse_helpers(self):
        parsed = telegram_module.parse_tme_page(PREVIEW_HTML)
        self.assertEqual(parsed["page_title"], "Pavel Durov")
        self.assertEqual(parsed["og_description"], "Public fixture description")
        info = telegram_module.parse_tme_channel_info(CHANNEL_HTML)
        self.assertEqual(info["title"], "Durov")
        self.assertEqual(info["counters"], [{"value": "2.5M", "type": "subscribers"}])
        posts = telegram_module.parse_tme_posts(CHANNEL_HTML, "durov")
        self.assertEqual([post["post"] for post in posts], ["durov/123", "durov/124"])
        self.assertEqual(telegram_module.parse_tme_posts(CHANNEL_HTML, "other"), [])
        pivots = telegram_module.build_reverse_image_pivots("https://example.net/a b.jpg")
        self.assertTrue(all("a%20b.jpg" in link for _label, link in pivots))
        self.assertEqual(telegram_module.validate_telegram_username("@durov"), "durov")
        with self.assertRaises(ValueError):
            telegram_module.validate_telegram_username("bad-name")
        self.assertEqual(telegram_module.parse_telegram_target("https://t.me/s/durov")["handle"], "durov")
        self.assertEqual(telegram_module.parse_telegram_target("http://t.me/durov")["handle"], "durov")
        with self.assertRaises(ValueError):
            telegram_module.parse_telegram_target("http://example.net/cat.jpg")


if __name__ == "__main__":
    unittest.main()
