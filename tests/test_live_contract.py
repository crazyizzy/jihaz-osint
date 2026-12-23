"""Opt-in live network contract smoke tests (set JIHAZ_LIVE=1)."""
from __future__ import annotations

import os
import unittest

import support  # noqa: F401
from jihaz.config import Config
from jihaz.modules.base import ModuleContext
from jihaz.modules.dnsutil import resolve_values
from jihaz.modules.search import SearchModule
from jihaz.net import HttpClient


@unittest.skipUnless(os.environ.get("JIHAZ_LIVE") == "1", "set JIHAZ_LIVE=1 to run live checks")
class LiveContractTests(unittest.TestCase):
    def setUp(self):
        self.config = Config(rate_limit=0, max_retries=0, timeout=15)
        self.http = HttpClient(self.config)
        self.ctx = ModuleContext(http=self.http, config=self.config)

    def test_dns_doh_example_com(self):
        values = resolve_values(self.http, "example.com", "A")
        self.assertTrue(any(v.count(".") == 3 for v in values))

    def test_search_module_live(self):
        res = SearchModule().timed_run(self.ctx, "example.com", {"max_results": "3"})
        self.assertIn(res.status, {"ok", "partial"})
        self.assertIsInstance(res.sections, dict)


if __name__ == "__main__":
    unittest.main()
