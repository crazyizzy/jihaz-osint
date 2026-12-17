"""Robustness fuzzing for every registered module (offline, all requests 404)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import support
from support import FakeHttp, make_config, make_ctx
from jihaz.modules import discover_modules
from jihaz.modules.base import ModuleResult
from jihaz.util import PathSafetyError

ALLOWED_STATUSES = {"ok", "partial", "failed", "skipped"}

FUZZ_TARGETS = [
    None,
    "",
    "\x1b[31m../../etc/passwd\x1b[0m",
    "  ",
    "a b",
    "\x00\x01",
    "x" * 400,
]

# A target that must be rejected by each module with a failed ModuleResult.
INVALID_TARGETS = {
    "username": "bad user!",
    "email": "not-an-email",
    "headers": "no-colons-at-all",
    "phone": "not-a-phone",
    "github": "bad user!",
    "telegram": "ab",
    "domain": "localhost",
    "ip": "999.1.1.1",
    "webarchive": "not a domain",
    "darkweb": "",
    "crypto": "not-an-address",
    "geoint": "this-is-way-too-long",
    "filemeta": "/nonexistent/jihaz/test/file/path.txt",
    "image": "not a url",
    "roblox": "a",
}


class ModuleRobustnessTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.config = make_config(self.tmp)

    def test_discoverable_modules_do_not_raise_on_hostile_targets(self):
        modules = discover_modules()
        self.assertTrue(modules)
        for key, module in modules.items():
            for target in FUZZ_TARGETS:
                with self.subTest(key=key, target=repr(target)):
                    ctx = make_ctx(FakeHttp(), self.config)
                    try:
                        result = module.timed_run(ctx, target, {})
                    except Exception as exc:  # noqa: BLE001 - the point of the test
                        self.fail(f"{key}.timed_run raised {type(exc).__name__}: {exc}")
                    self.assertIsInstance(result, ModuleResult)
                    self.assertIn(result.status, ALLOWED_STATUSES)
                    self.assertEqual(result.key, key)
                    self.assertIsInstance(result.duration_ms, int)
                    self.assertGreaterEqual(result.duration_ms, 0)
                    self.assertIsInstance(result.sections, dict)
                    self.assertIsInstance(result.errors, list)
                    if result.status == "failed":
                        self.assertTrue(result.errors, f"{key} failed without an error message")

    def test_module_run_itself_never_raises_for_invalid_targets(self):
        # run() must fail gracefully itself; callers also have timed_run as a backstop.
        for key, module in discover_modules().items():
            with self.subTest(key=key):
                ctx = make_ctx(FakeHttp(), self.config)
                try:
                    result = module.run(ctx, None, {})
                except Exception as exc:  # noqa: BLE001
                    self.fail(f"{key}.run raised {type(exc).__name__}: {exc}")
                self.assertIsInstance(result, ModuleResult)
                self.assertIn(result.status, ALLOWED_STATUSES)

    def test_invalid_targets_fail_gracefully(self):
        modules = discover_modules()
        for key, module in modules.items():
            invalid = INVALID_TARGETS.get(key)
            if invalid is None:
                continue
            with self.subTest(key=key, target=repr(invalid)):
                ctx = make_ctx(FakeHttp(), self.config)
                try:
                    result = module.run(ctx, invalid, {})
                except Exception as exc:  # noqa: BLE001
                    self.fail(f"{key}.run raised {type(exc).__name__}: {exc}")
                self.assertIsInstance(result, ModuleResult)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_fuzz_never_creates_files_in_temp_base(self):
        # Modules must not write files; the temp base dir should remain untouched.
        base = self.tmp / "base"
        base.mkdir()
        for key, module in discover_modules().items():
            for target in (None, "", "../../etc/passwd"):
                ctx = make_ctx(FakeHttp(), make_config(base))
                module.timed_run(ctx, target, {})
        self.assertEqual(list(base.iterdir()), [])

    def test_entity_types_used_by_modules_are_known(self):
        from jihaz.modules.base import ENTITY_TYPES

        modules = discover_modules()
        for key, module in modules.items():
            with self.subTest(key=key):
                ctx = make_ctx(FakeHttp(), self.config)
                result = module.timed_run(ctx, None, {})
                for finding in result.findings:
                    self.assertIn(finding.etype, ENTITY_TYPES, f"{key} emitted unknown etype {finding.etype}")
                    self.assertTrue(finding.source, f"{key} emitted a finding without a source")


if __name__ == "__main__":
    unittest.main()
