"""CLI smoke tests and orchestrator flow tests (offline, temp dirs, monkeypatched modules)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from support import ROOT, FakeHttp
from jihaz import cli
from jihaz.config import Config
from jihaz.modules.base import ModuleResult, OSINTModule
from jihaz.orchestrator import Orchestrator
from jihaz.scope import ScopeNotConfirmed


class FakeModule(OSINTModule):
    key = "fakey"
    name = "FAKE MODULE"
    description = "Deterministic fake module for offline tests"
    category = "specialized"
    target_label = "FAKE TARGET"
    order = 1

    def run(self, ctx, target, options=None):
        res = self.result(target)
        res.add_section("FAKE SECTION", ["hello", "world"])
        res.add_finding("ip", "8.8.8.8", "fake source", confidence="high", detail="test")
        return res


class BoomModule(OSINTModule):
    key = "boom"
    name = "BOOM MODULE"
    category = "specialized"

    def run(self, ctx, target, options=None):
        raise RuntimeError("kaboom")


def isolated_env(base_dir: Path, home: Path) -> dict[str, str]:
    """Environment with no operator JIHAZ_* variables or real-home config."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("JIHAZ_")}
    for key in ("GITHUB_TOKEN", "HIBP_API_KEY", "URLSCAN_API_KEY", "ABUSEIPDB_API_KEY",
                "SHODAN_API_KEY", "VIRUSTOTAL_API_KEY"):
        env.pop(key, None)
    env["JIHAZ_BASE_DIR"] = str(base_dir)
    env["HOME"] = str(home)
    return env


class OrchestratorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.base = self.tmp / "cases"
        self.config = Config(base_dir=self.base, rate_limit=0, max_retries=0, timeout=1)
        self.fake = FakeModule()
        self.orch = Orchestrator(self.config, http=FakeHttp())

    def tearDown(self):
        self.orch.close()

    def test_authorization_refusal_raises_and_creates_nothing(self):
        with (
            mock.patch.object(self.orch, "_resolve_module", return_value=self.fake),
            mock.patch.object(sys, "stdin", io.StringIO("YES\n")),
        ):
            with self.assertRaises(ScopeNotConfirmed):
                self.orch.run_module("fakey", "target", authorized=False, assume_yes=False, interaction="cli")
        self.assertEqual(self.orch.db.list_cases(20), [])
        stats = self.orch.db.stats()
        self.assertEqual(stats["counts"], {"cases": 0, "entities": 0, "runs": 0})
        self.assertEqual([p.name for p in self.base.iterdir() if p.is_dir()], [])

    def test_authorized_run_creates_case_entities_run_and_dossier(self):
        with mock.patch.object(self.orch, "_resolve_module", return_value=self.fake):
            outcome = self.orch.run_module("fakey", "target", authorized=True, interaction="cli")
        self.assertEqual(outcome["case"]["module"], "fakey")
        self.assertEqual(outcome["case"]["target"], "target")
        self.assertTrue(outcome["case"]["authorized"])
        self.assertIn("authorization confirmed by operator", outcome["case"]["scope_note"])
        self.assertEqual(outcome["case"]["status"], "ok")
        case_dir = Path(outcome["case"]["path"])
        self.assertTrue(case_dir.is_dir())
        self.assertTrue(str(case_dir.resolve()).startswith(str(self.base.resolve())))

        result = outcome["result"]
        self.assertIsInstance(result, ModuleResult)
        self.assertEqual(result.key, "fakey")
        self.assertEqual(result.status, "ok")
        self.assertEqual(outcome["inserted"], 1)

        entities = self.orch.db.entities_for_case(outcome["case"]["name"])
        self.assertEqual(len(entities), 1)
        self.assertEqual(entities[0]["etype"], "ip")
        self.assertEqual(entities[0]["val"], "8.8.8.8")
        self.assertEqual(entities[0]["src"], "fake source")
        self.assertEqual(len(outcome["entities"]), 1)
        self.assertEqual(outcome["entities"][0]["val"], "8.8.8.8")

        runs = self.orch.db.runs_for_case(outcome["case"]["name"])
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "ok")
        self.assertEqual(runs[0]["module"], "fakey")
        persisted_result = json.loads(runs[0]["result_json"])
        self.assertEqual(persisted_result["key"], "fakey")
        self.assertEqual(persisted_result["findings"][0]["value"], "8.8.8.8")

        self.assertIsNotNone(outcome["dossier_path"])
        dossier = Path(outcome["dossier_path"])
        self.assertEqual(dossier, case_dir / "DOSSIER.html")
        self.assertTrue(dossier.is_file())
        html = dossier.read_text(encoding="utf-8")
        self.assertIn("FAKE SECTION", html)
        self.assertIn("hello", html)
        self.assertIn("8.8.8.8", html)
        self.assertIn("fake source", html)

        row = self.orch.db.get_case(outcome["case"]["name"])
        self.assertEqual(row["authorized"], 1)
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["module"], "fakey")
        self.assertEqual(row["target"], "target")

    def test_require_scope_confirmation_false_allows_unattended_run(self):
        config = Config(base_dir=self.tmp / "cases2", require_scope_confirmation=False, rate_limit=0)
        orch = Orchestrator(config, http=FakeHttp())
        self.addCleanup(orch.close)
        with (
            mock.patch.object(orch, "_resolve_module", return_value=self.fake),
            mock.patch.object(sys, "stdin", io.StringIO("")),
        ):
            outcome = orch.run_module("fakey", "target", authorized=False, interaction="cli")
        self.assertEqual(outcome["result"].status, "ok")
        self.assertFalse(outcome["case"]["authorized"])
        self.assertIn("scope confirmation disabled by configuration", outcome["case"]["scope_note"])
        self.assertIsNotNone(outcome["dossier_path"])

    def test_module_exception_is_captured_as_failed_result(self):
        boom = BoomModule()
        with mock.patch.object(self.orch, "_resolve_module", return_value=boom):
            outcome = self.orch.run_module(
                "boom", "target", authorized=True, interaction="cli", write_report=False
            )
        result = outcome["result"]
        self.assertEqual(result.status, "failed")
        self.assertTrue(any("RuntimeError: kaboom" in error for error in result.errors))
        self.assertIsNone(outcome["dossier_path"])
        case_name = outcome["case"]["name"]
        runs = self.orch.db.runs_for_case(case_name)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "failed")
        self.assertIn("kaboom", runs[0]["error"])
        self.assertEqual(self.orch.db.get_case(case_name)["status"], "failed")

    def test_unknown_module_raises_value_error_and_creates_no_case(self):
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            with self.assertRaises(ValueError):
                self.orch.run_module("no-such-module", "target", authorized=True)
        self.assertEqual(self.orch.db.list_cases(20), [])

    def test_missing_target_is_rejected(self):
        with mock.patch.object(self.orch, "_resolve_module", return_value=self.fake):
            with self.assertRaises(ValueError):
                self.orch.run_module("fakey", "   ", authorized=True)
        self.assertEqual(self.orch.db.list_cases(20), [])


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.base = self.tmp / "cli_cases"
        self.empty_config = self.tmp / "empty.toml"
        self.empty_config.write_text("# empty test config\n", encoding="utf-8")

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, isolated_env(self.base, self.home), clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_help_via_subprocess(self):
        # Keep the interpreter's real environment (so optional GUI deps such as rich are
        # importable) but remove any operator JIHAZ_* settings and point the base dir at tmp.
        env = {key: value for key, value in os.environ.items() if not key.startswith("JIHAZ_")}
        env["JIHAZ_BASE_DIR"] = str(self.base)
        env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [sys.executable, "-m", "jihaz", "--help"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("usage:", proc.stdout.lower())
        for token in ("run", "modules", "cases", "version"):
            self.assertIn(token, proc.stdout)

    def test_version_text_and_json(self):
        code, out, err = self.run_main(["version"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("jihaz "))
        self.assertIn("JIHĀZ", out)
        self.assertEqual(err, "")

        code, out, err = self.run_main(["version", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["name"], "jihaz")
        self.assertEqual(payload["app"], "JIHĀZ AL-ISTIKHBĀRĀT")
        self.assertTrue(payload["version"])

    def test_modules_json_lists_registry(self):
        code, out, err = self.run_main(["modules", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertIsInstance(payload, list)
        keys = {item["key"] for item in payload}
        expected = {
            "username", "email", "headers", "phone", "github", "telegram",
            "domain", "ip", "webarchive", "darkweb",
            "crypto", "geoint", "filemeta", "image", "roblox", "dorks", "search",
        }
        self.assertTrue(expected.issubset(keys), expected - keys)
        self.assertEqual(len(payload), 17)
        for item in payload:
            self.assertEqual(set(item), {
                "key", "name", "category", "description", "target_label",
                "needs_target", "order", "options",
            })
            self.assertTrue(item["name"])
            self.assertIsInstance(item["options"], dict)

    @staticmethod
    def _patch_registry(fake):
        return (
            mock.patch("jihaz.modules.discover_modules", return_value={"fakey": fake}),
            mock.patch("jihaz.modules.discovery_errors", return_value=[]),
        )

    def test_run_json_is_machine_readable(self):
        fake = FakeModule()
        p1, p2 = self._patch_registry(fake)
        out, err = io.StringIO(), io.StringIO()
        with (
            p1, p2,
            mock.patch.dict(os.environ, isolated_env(self.base, self.home), clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main([
                "run", "fakey", "target", "--authorized", "--json", "--no-report",
                "--config", str(self.empty_config),
            ])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(set(payload), {"case", "result", "entities", "dossier_path", "brief", "inserted"})
        self.assertEqual(payload["case"]["module"], "fakey")
        self.assertEqual(payload["case"]["target"], "target")
        self.assertTrue(payload["case"]["authorized"])
        self.assertEqual(payload["result"]["key"], "fakey")
        self.assertEqual(payload["result"]["status"], "ok")
        self.assertEqual(payload["result"]["findings"][0]["value"], "8.8.8.8")
        self.assertEqual(payload["entities"][0]["val"], "8.8.8.8")
        self.assertEqual(payload["inserted"], 1)
        self.assertIsNone(payload["dossier_path"])
        case_dir = self.base / payload["case"]["name"]
        self.assertTrue(case_dir.is_dir())

    def test_run_json_with_report_writes_dossier(self):
        fake = FakeModule()
        p1, p2 = self._patch_registry(fake)
        out, err = io.StringIO(), io.StringIO()
        with (
            p1, p2,
            mock.patch.dict(os.environ, isolated_env(self.base, self.home), clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main([
                "run", "fakey", "target", "--authorized", "--json",
                "--config", str(self.empty_config),
            ])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertIsNotNone(payload["dossier_path"])
        self.assertTrue(Path(payload["dossier_path"]).is_file())
        self.assertIn("FAKE SECTION", Path(payload["dossier_path"]).read_text(encoding="utf-8"))

    def test_run_without_authorization_is_refused(self):
        fake = FakeModule()
        p1, p2 = self._patch_registry(fake)
        out, err = io.StringIO(), io.StringIO()
        with (
            p1, p2,
            mock.patch.dict(os.environ, isolated_env(self.base, self.home), clear=True),
            mock.patch.object(sys, "stdin", io.StringIO("YES\n")),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main([
                "run", "fakey", "target", "--json", "--config", str(self.empty_config),
            ])
        self.assertEqual(code, 2)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("authorization not confirmed", err.getvalue())
        self.assertEqual([p.name for p in self.base.iterdir() if p.is_dir()], [])

    def test_cases_wipe_and_db_stats_work_on_temp_base(self):
        # First create a case through the JSON run path, then list/delete through the CLI.
        fake = FakeModule()
        p1, p2 = self._patch_registry(fake)
        env = isolated_env(self.base, self.home)
        with (
            p1, p2,
            mock.patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = cli.main([
                "run", "fakey", "target", "--authorized", "--no-report",
                "--config", str(self.empty_config),
            ])
        self.assertEqual(code, 0)
        code, out, err = self.run_main([
            "cases", "list", "--json", "--config", str(self.empty_config),
        ])
        self.assertEqual(code, 0)
        cases = json.loads(out)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["module"], "fakey")
        code, out, err = self.run_main([
            "db", "stats", "--json", "--config", str(self.empty_config),
        ])
        self.assertEqual(code, 0)
        stats = json.loads(out)
        self.assertEqual(stats["counts"], {"cases": 1, "entities": 1, "runs": 1})
        code, out, err = self.run_main([
            "cases", "wipe", "--yes", "--config", str(self.empty_config),
        ])
        self.assertEqual(code, 0)
        self.assertEqual([p.name for p in self.base.iterdir() if p.is_dir()], [])
        code, out, err = self.run_main([
            "db", "stats", "--json", "--config", str(self.empty_config),
        ])
        self.assertEqual(json.loads(out)["counts"], {"cases": 0, "entities": 0, "runs": 0})


if __name__ == "__main__":
    unittest.main()
