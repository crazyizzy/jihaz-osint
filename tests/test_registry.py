"""Registry and module-contract tests (discovery, keys, base classes)."""
from __future__ import annotations

import importlib
import unittest

import support  # noqa: F401  (sets sys.path)
from jihaz.modules import (
    discover_modules,
    discovery_errors,
    get_module,
    list_modules,
    module_menu,
)
from jihaz.modules.base import ENTITY_TYPES, Finding, ModuleContext, ModuleResult, OSINTModule

# Keys required by CONTRACT.md (all module files currently shipped).
REQUIRED_KEYS = {
    "username", "email", "headers", "phone", "github", "telegram",
    "domain", "ip", "webarchive", "darkweb",
    "crypto", "geoint", "filemeta", "image", "roblox", "dorks", "search",
}


class RegistryTests(unittest.TestCase):
    def test_discover_modules_returns_expected_keys(self):
        modules = discover_modules()
        self.assertTrue(REQUIRED_KEYS.issubset(set(modules)), sorted(REQUIRED_KEYS - set(modules)))
        self.assertNotIn("base", modules)
        self.assertNotIn("dnsutil", modules)

    def test_discovery_errors_are_empty(self):
        discover_modules()
        self.assertEqual(discovery_errors(), [])
        # Calling twice must not accumulate stale errors.
        discover_modules()
        self.assertEqual(discovery_errors(), [])

    def test_every_module_honours_the_contract(self):
        for key, module in discover_modules().items():
            with self.subTest(key=key):
                self.assertIsInstance(module, OSINTModule)
                self.assertEqual(module.key, key)
                self.assertTrue(module.key)
                self.assertTrue(isinstance(module.name, str) and module.name)
                self.assertTrue(isinstance(module.description, str) and module.description)
                self.assertIn(module.category, {"identity", "infrastructure", "specialized", "general"})
                self.assertIsInstance(module.order, int)
                self.assertIsInstance(module.target_label, str)
                self.assertTrue(module.target_label)
                self.assertTrue(callable(module.run))
                self.assertTrue(callable(module.timed_run))
                self.assertTrue(callable(module.result))
                self.assertIsInstance(module.option_help, dict)
                # The MODULE instance lives in the file named after the key.
                source = importlib.import_module(f"jihaz.modules.{key}")
                self.assertIs(getattr(source, "MODULE", None), module)

    def test_expected_orders_and_categories(self):
        modules = discover_modules()
        expected = {
            "username": ("identity", 10), "email": ("identity", 20),
            "headers": ("identity", 30), "phone": ("identity", 40),
            "github": ("identity", 50), "telegram": ("identity", 60),
            "roblox": ("identity", 70),
            "domain": ("infrastructure", 10), "ip": ("infrastructure", 20),
            "webarchive": ("infrastructure", 30), "darkweb": ("infrastructure", 40),
            "crypto": ("specialized", 10), "geoint": ("specialized", 20),
            "filemeta": ("specialized", 30), "image": ("specialized", 40),
            "dorks": ("specialized", 50), "search": ("specialized", 60),
        }
        for key, (category, order) in expected.items():
            with self.subTest(key=key):
                self.assertIn(key, modules)
                self.assertEqual(modules[key].category, category)
                self.assertEqual(modules[key].order, order)

    def test_list_modules_is_sorted_and_get_module_works(self):
        modules = discover_modules()
        listed = list_modules()
        self.assertEqual(len(listed), len(modules))
        sort_keys = [(m.category, m.order, m.key) for m in listed]
        self.assertEqual(sort_keys, sorted(sort_keys))
        self.assertEqual([key for key, _ in module_menu()], [m.key for m in listed])
        self.assertIs(get_module("username"), modules["username"])
        self.assertIsNone(get_module("does-not-exist"))


class ModuleResultTests(unittest.TestCase):
    def test_add_section_stringifies_and_handles_empty(self):
        res = ModuleResult(key="k", title="t", target="x")
        res.add_section("S", ["a", 1, None, {"k": "v"}])
        res.add_section("S", ["b"])
        self.assertEqual(res.sections["S"], ["a", "1", "", "{'k': 'v'}", "b"])
        res.add_section("EMPTY", [])
        self.assertEqual(res.sections["EMPTY"], [])
        res.add_section("NONE", None)
        self.assertEqual(res.sections["NONE"], [])

    def test_add_finding_skips_blank_values_and_to_dict(self):
        res = ModuleResult(key="k", title="t", target="x")
        added = res.add_finding("ip", "8.8.8.8", "src", confidence="high", detail="d")
        res.add_finding("ip", "", "src")
        res.add_finding("ip", None, "src")
        res.add_finding("ip", "None", "src")
        res.add_finding("ip", "null", "src")
        self.assertEqual(len(res.findings), 1)
        self.assertIsInstance(added, Finding)
        self.assertEqual(added.etype, "ip")
        self.assertEqual(added.value, "8.8.8.8")
        self.assertEqual(added.source, "src")
        data = res.to_dict()
        self.assertEqual(data["key"], "k")
        self.assertEqual(data["status"], "ok")
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["value"], "8.8.8.8")
        self.assertEqual(res.to_dict()["findings"][0]["source"], "src")
        self.assertIn(data["status"], {"ok", "partial", "failed", "skipped"})
        self.assertIn("duration_ms", data)

    def test_error_dedupes_and_marks_partial_then_fail_marks_failed(self):
        res = ModuleResult()
        self.assertEqual(res.status, "ok")
        res.error("boom")
        res.error("boom")
        self.assertEqual(res.errors, ["boom"])
        self.assertEqual(res.status, "partial")
        self.assertIs(res.fail("fatal"), res)
        self.assertEqual(res.status, "failed")
        self.assertIn("fatal", res.errors)

    def test_timed_run_catches_exceptions(self):
        class Boom(OSINTModule):
            key = "boom"
            name = "BOOM"

            def run(self, ctx, target, options=None):
                raise RuntimeError("kaboom")

        module = Boom()
        ctx = ModuleContext(http=object(), config=object())
        res = module.timed_run(ctx, "target")
        self.assertIsInstance(res, ModuleResult)
        self.assertEqual(res.status, "failed")
        self.assertEqual(res.key, "boom")
        self.assertEqual(res.target, "target")
        self.assertIn("kaboom", res.errors[0])
        self.assertIsInstance(res.duration_ms, int)

    def test_entity_types_constant_has_core_types(self):
        for etype in ("username", "email", "domain", "ip", "url", "hash", "wallet", "onion"):
            self.assertIn(etype, ENTITY_TYPES)


if __name__ == "__main__":
    unittest.main()
