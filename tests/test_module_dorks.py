import unittest
from jihaz.config import Config
from jihaz.modules.base import ModuleContext
from jihaz.modules.dorks import DorksModule


class DorksModuleTests(unittest.TestCase):
    def setUp(self):
        self.mod = DorksModule()
        self.ctx = ModuleContext(http=None, config=Config(rate_limit=0))

    def test_domain_dorks_and_links(self):
        res = self.mod.run(self.ctx, "example.com", {})
        self.assertEqual(res.status, "ok")
        self.assertTrue(any("site:example.com" in x for x in res.sections["DORKS (queries)"]))
        links = res.sections["SEARCH LINKS (not fetched)"]
        self.assertTrue(any("google.com/search?q=" in x for x in links))
        self.assertTrue(any(f.etype == "domain" for f in res.findings))

    def test_email_encoding_and_no_links_option(self):
        res = self.mod.run(self.ctx, "user@example.com", {"include_links": "false"})
        self.assertEqual(res.status, "ok")
        self.assertNotIn("SEARCH LINKS (not fetched)", res.sections)
        self.assertTrue(any(f.etype == "email" for f in res.findings))
        res2 = self.mod.run(self.ctx, "user@example.com", {})
        self.assertTrue(any("%40example.com" in x for x in res2.sections["SEARCH LINKS (not fetched)"]))

    def test_options_and_dedupe(self):
        res = self.mod.run(self.ctx, "example.com", {"max_queries": "2", "engines": "google"})
        queries = res.sections["DORKS (queries)"]
        self.assertEqual(len(queries), 2)
        links = res.sections["SEARCH LINKS (not fetched)"]
        self.assertEqual(len(links), 2)
        self.assertTrue(all(x.startswith("Google |") for x in links))

    def test_invalid_inputs_and_ansi(self):
        self.assertEqual(self.mod.run(self.ctx, "", {}).status, "failed")
        self.assertEqual(self.mod.run(self.ctx, None, {}).status, "failed")
        res = self.mod.run(self.ctx, "\x1b[31mexample.com\x1b[0m", {})
        self.assertEqual(res.status, "ok")
        self.assertTrue(any(f.etype == "domain" and f.value == "example.com" for f in res.findings))
        self.assertEqual(self.mod.run(self.ctx, "195.12.34.56", {}).findings[0].etype, "ip")
        self.assertEqual(self.mod.run(self.ctx, "https://example.com/path?x=1", {}).findings[0].etype, "url")
        self.assertEqual(self.mod.run(self.ctx, "@handle", {}).findings[0].etype, "username")


if __name__ == "__main__":
    unittest.main()
