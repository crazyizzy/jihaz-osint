"""Tests for the local plugin SDK (discovery, validation, scaffolding, audit)."""
from __future__ import annotations

import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import support
from jihaz import plugins
from jihaz.modules.base import ModuleResult, OSINTModule
from jihaz.plugins import PluginLoadError


def _plugin_source(
    key: str,
    *,
    name: str = "Test Plugin",
    description: str = "A test plugin.",
    category: str = "specialized",
    target_label: str = "TARGET",
    option_help: str = "{}",
    imports: str = "",
    extra_class: str = "",
) -> str:
    """Build a small plugin module source with the given attributes."""
    return (
        "from jihaz.modules.base import OSINTModule\n"
        f"{imports}\n\n"
        "class TestPlugin(OSINTModule):\n"
        f"    key = {key!r}\n"
        f"    name = {name!r}\n"
        f"    description = {description!r}\n"
        f"    category = {category!r}\n"
        f"    target_label = {target_label!r}\n"
        f"    option_help = {option_help}\n"
        f"{extra_class}"
        "    def run(self, ctx, target, options=None):\n"
        "        result = self.result(target)\n"
        "        result.add_section('TEST', ['ok'])\n"
        "        return result\n\n"
        "MODULE = TestPlugin()\n"
    )


class PluginTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write(self, name: str, content: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content), encoding="utf-8")
        return path


class PluginDirTests(PluginTestCase):
    def test_default_dir_is_under_home(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(plugins.PLUGIN_DIR_ENV, None)
            self.assertEqual(plugins.plugin_dir(), Path.home() / ".config" / "jihaz" / "plugins")

    def test_env_override_expands_user(self):
        with mock.patch.dict(os.environ, {plugins.PLUGIN_DIR_ENV: "~/custom-plugins"}):
            self.assertEqual(plugins.plugin_dir(), Path.home() / "custom-plugins")

    def test_empty_env_falls_back_to_default(self):
        with mock.patch.dict(os.environ, {plugins.PLUGIN_DIR_ENV: "   "}):
            self.assertEqual(plugins.plugin_dir(), Path.home() / ".config" / "jihaz" / "plugins")


class DiscoveryTests(PluginTestCase):
    def test_empty_and_missing_directory_are_not_errors(self):
        self.assertEqual(plugins.discover_plugins(self.root), ([], []))
        missing = self.root / "does-not-exist"
        self.assertEqual(plugins.discover_plugins(missing), ([], []))

    def test_valid_plugin_returns_module(self):
        self.write("my_plugin.py", _plugin_source("my_plugin", name="My Plugin"))
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(errors, [])
        self.assertEqual([module.key for module in modules], ["my_plugin"])
        self.assertEqual(modules[0].name, "My Plugin")
        self.assertIsInstance(modules[0], OSINTModule)

    def test_helper_files_starting_with_underscore_are_ignored(self):
        self.write("_helper.py", "VALUE = 1\n")
        self.write("real.py", _plugin_source("real"))
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(errors, [])
        self.assertEqual([module.key for module in modules], ["real"])

    def test_package_with_init_and_package_with_plugin_py(self):
        self.write("pkg_init/__init__.py", _plugin_source("pkg_init"))
        self.write("pkg_plugin/plugin.py", _plugin_source("pkg_plugin"))
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(module.key for module in modules), ["pkg_init", "pkg_plugin"])

    def test_symlinked_plugin_is_skipped(self):
        outside_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(outside_tmp.cleanup)
        outside = Path(outside_tmp.name)
        target = outside / "linked.py"
        target.write_text(_plugin_source("linked"), encoding="utf-8")
        try:
            (self.root / "linked.py").symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this platform")
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(modules, [])
        self.assertEqual(errors, [])

    def test_reserved_key_collision_is_rejected(self):
        self.write("taken.py", _plugin_source("taken"))
        modules, errors = plugins.discover_plugins(self.root, reserved_keys={"taken"})
        self.assertEqual(modules, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("collides with a built-in module", errors[0])

    def test_default_reserved_keys_include_builtin_modules(self):
        self.write("domain.py", _plugin_source("domain"))
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(modules, [])
        self.assertTrue(any("collides" in error for error in errors), errors)
        self.assertIn("domain", plugins._builtin_module_keys())

    def test_auto_reserved_keys_exclude_plugins_from_a_wired_registry(self):
        from jihaz import modules as registry

        class Core(OSINTModule):
            key = "core"
            name = "Core"
            description = "Core module."
            target_label = "TARGET"

            def run(self, ctx, target, options=None):
                return ModuleResult(key="core", target=target)

        plugin_class = type(
            "WiredPlugin",
            (OSINTModule,),
            {
                "__module__": "_jihaz_plugin_wired_deadbeef",
                "key": "wired",
                "name": "Wired",
                "description": "Plugin already merged by a wired registry.",
                "target_label": "TARGET",
                "run": lambda self, ctx, target, options=None: ModuleResult(key="wired", target=target),
            },
        )
        wired = {"core": Core(), "wired": plugin_class()}
        with mock.patch.object(registry, "discover_modules", return_value=wired):
            self.assertEqual(plugins._builtin_module_keys(), {"core"})

    def test_duplicate_plugin_keys_first_wins(self):
        self.write("a.py", _plugin_source("dup"))
        self.write("b.py", _plugin_source("dup"))
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual([module.key for module in modules], ["dup"])
        self.assertEqual(len(errors), 1)
        self.assertIn("duplicate plugin key", errors[0])
        self.assertIn("b.py", errors[0])

    def test_missing_module_export_is_an_error(self):
        self.write("empty.py", '"""No MODULE here."""\nVALUE = 1\n')
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(modules, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("no MODULE instance", errors[0])

    def test_module_that_is_not_an_osintmodule_is_an_error(self):
        self.write("wrong.py", "MODULE = object()\n")
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(modules, [])
        self.assertIn("MODULE must be an OSINTModule instance", errors[0])

    def test_import_failure_is_reported_not_raised(self):
        self.write("broken.py", "raise RuntimeError('kaboom at import')\n")
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(modules, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("RuntimeError", errors[0])
        self.assertIn("kaboom at import", errors[0])

    def test_contract_violation_is_reported(self):
        self.write("nameless.py", _plugin_source("nameless", name=""))
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(modules, [])
        self.assertIn("name must be a non-empty string", errors[0])

    def test_plugin_path_that_is_a_file_is_an_error(self):
        path = self.write("not_a_dir.py", "VALUE = 1\n")
        modules, errors = plugins.discover_plugins(path)
        self.assertEqual(modules, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("not a directory", errors[0])

    def test_sibling_helper_import_works_and_path_is_restored(self):
        helper = "_helper_" + str(abs(hash(str(self.root))) % 100000)
        self.write(f"{helper}.py", "VALUE = 'from helper'\n")
        self.write(
            "uses_helper.py",
            _plugin_source(
                "uses_helper",
                description=helper,
                imports=f"import {helper}",
                extra_class=f"    helper_value = {helper}.VALUE\n",
            ),
        )
        before = list(sys.path)
        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(errors, [])
        self.assertEqual(modules[0].helper_value, "from helper")
        self.assertEqual(list(sys.path), before)
        self.assertNotIn(str(self.root), sys.path)


class PluginStatusTests(PluginTestCase):
    def test_status_rows_cover_valid_invalid_and_duplicate(self):
        good = self.write("good.py", _plugin_source("good", name="Good"))
        bad = self.write("bad.py", "MODULE = object()\n")
        self.write("dup_a.py", _plugin_source("dup_key"))
        dup_b = self.write("dup_b.py", _plugin_source("dup_key"))
        rows = plugins.plugin_status(self.root)
        by_path = {row["path"]: row for row in rows}
        self.assertEqual(set(by_path), {str(good), str(bad), str(dup_b),
                                        str(self.root / "dup_a.py")})
        for row in rows:
            self.assertEqual(set(row), {"path", "key", "name", "error"})
        self.assertEqual(by_path[str(good)]["key"], "good")
        self.assertEqual(by_path[str(good)]["name"], "Good")
        self.assertEqual(by_path[str(good)]["error"], "")
        self.assertEqual(by_path[str(bad)]["key"], "")
        self.assertIn("OSINTModule", by_path[str(bad)]["error"])
        self.assertIn("duplicate plugin key", by_path[str(dup_b)]["error"])

    def test_status_for_missing_directory_is_empty(self):
        self.assertEqual(plugins.plugin_status(self.root / "nope"), [])

    def test_status_for_file_path_reports_error_row(self):
        path = self.write("file.py", "VALUE = 1\n")
        rows = plugins.plugin_status(path)
        self.assertEqual(len(rows), 1)
        self.assertIn("not a directory", rows[0]["error"])


class ValidationTests(unittest.TestCase):
    class _Valid(OSINTModule):
        key = "valid"
        name = "Valid Plugin"
        description = "A valid plugin."
        category = "specialized"
        target_label = "TARGET"
        option_help = {"depth": "how deep to look"}

        def run(self, ctx, target, options=None):
            return ModuleResult(key=self.key, target=target)

    def assert_issue(self, module, fragment):
        issues = plugins.validate_plugin_module(module)
        self.assertTrue(any(fragment in issue for issue in issues), issues)

    def test_valid_module_has_no_issues(self):
        self.assertEqual(plugins.validate_plugin_module(self._Valid()), [])

    def test_non_module_is_rejected(self):
        issues = plugins.validate_plugin_module(object())
        self.assertEqual(len(issues), 1)
        self.assertIn("OSINTModule", issues[0])

    def test_required_string_fields(self):
        class NoKey(self._Valid):
            key = ""

        class SpaceKey(self._Valid):
            key = "bad key"

        class NoName(self._Valid):
            name = ""

        class NoDescription(self._Valid):
            description = "   "

        class NoTargetLabel(self._Valid):
            target_label = ""

        self.assert_issue(NoKey(), "key must be a non-empty string")
        self.assert_issue(SpaceKey(), "key must not contain whitespace")
        self.assert_issue(NoName(), "name must be a non-empty string")
        self.assert_issue(NoDescription(), "description must be a non-empty string")
        self.assert_issue(NoTargetLabel(), "target_label must be a non-empty string")

    def test_run_must_be_callable(self):
        class NoRun(self._Valid):
            run = None

        self.assert_issue(NoRun(), "run must be callable")

    def test_category_must_be_allowed(self):
        class WrongCategory(self._Valid):
            category = "nonsense"

        self.assert_issue(WrongCategory(), "category must be one of")

    def test_option_help_must_be_dict_of_strings(self):
        class ListHelp(self._Valid):
            option_help = ["not", "a", "dict"]

        class BadValue(self._Valid):
            option_help = {"depth": 5}

        self.assert_issue(ListHelp(), "option_help must be a dict")
        self.assert_issue(BadValue(), "option_help keys and values must be strings")


class ScaffoldTests(PluginTestCase):
    def test_scaffold_creates_loadable_module_that_runs_offline(self):
        path = plugins.scaffold_plugin(
            "sample_plugin",
            "Sample Plugin",
            "Passive demo plugin.",
            directory=self.root,
        )
        self.assertEqual(path, self.root / "sample_plugin.py")
        self.assertTrue(path.is_file())
        self.assertEqual(plugins.audit_plugin_file(path), [])

        modules, errors = plugins.discover_plugins(self.root)
        self.assertEqual(errors, [])
        self.assertEqual([module.key for module in modules], ["sample_plugin"])
        module = modules[0]
        self.assertEqual(module.name, "Sample Plugin")
        self.assertEqual(module.category, "specialized")
        self.assertIsInstance(module.option_help, dict)

        fake = support.FakeHttp()
        result = module.timed_run(support.make_ctx(fake), "example.com")
        self.assertIsInstance(result, ModuleResult)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.key, "sample_plugin")
        self.assertEqual(result.target, "example.com")
        self.assertIn("PLUGIN", result.sections)
        self.assertEqual(fake.calls, [])

    def test_scaffold_uses_plugin_dir_env_when_no_directory_given(self):
        with mock.patch.dict(os.environ, {plugins.PLUGIN_DIR_ENV: str(self.root)}):
            path = plugins.scaffold_plugin("env_plugin", "Env Plugin", "Uses env dir.")
        self.assertEqual(path, self.root / "env_plugin.py")

    def test_scaffold_refuses_to_overwrite(self):
        plugins.scaffold_plugin("existing", "Existing", "First version.", directory=self.root)
        with self.assertRaises(FileExistsError):
            plugins.scaffold_plugin("existing", "Existing", "Second version.", directory=self.root)

    def test_scaffold_rejects_bad_keys_without_writing_files(self):
        for key in ("", "Bad-Key", "1abc", "../escape", "has space", "a" * 65):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    plugins.scaffold_plugin(key, "Name", "Description", directory=self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_scaffold_requires_name_and_description(self):
        with self.assertRaises(ValueError):
            plugins.scaffold_plugin("noname", "  ", "Description", directory=self.root)
        with self.assertRaises(ValueError):
            plugins.scaffold_plugin("nodesc", "Name", "", directory=self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_scaffold_rejects_builtin_key(self):
        with self.assertRaises(ValueError):
            plugins.scaffold_plugin("domain", "Domain Copy", "Would collide.", directory=self.root)
        self.assertFalse((self.root / "domain.py").exists())


class AuditTests(PluginTestCase):
    def test_audit_detects_dangerous_patterns(self):
        path = self.write(
            "danger.py",
            '''import subprocess
import os
import urllib.request
import socket

def go():
    subprocess.run(["true"], shell=True)
    os.system("true")
    eval("1 + 1")
    exec("x = 1")
    return os.environ["HOME"], cookies, ".netrc"
''',
        )
        warnings = plugins.audit_plugin_file(path)
        joined = "\n".join(warnings)
        for fragment in (
            "subprocess",
            "shell=True",
            "os.system",
            "eval()",
            "exec()",
            "urllib",
            "socket",
            "environment variables",
            "credentials/cookies",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, joined)
        self.assertTrue(all(warning.startswith(str(path)) for warning in warnings))

    def test_audit_reports_line_numbers(self):
        path = self.write("lined.py", "VALUE = 1\nimport subprocess\n")
        warnings = plugins.audit_plugin_file(path)
        self.assertTrue(any(":2:" in warning for warning in warnings), warnings)

    def test_audit_skips_full_line_comments(self):
        path = self.write(
            "commented.py",
            '''# import subprocess
# eval("1 + 1")
VALUE = 1
''',
        )
        self.assertEqual(plugins.audit_plugin_file(path), [])

    def test_audit_is_static_and_does_not_execute(self):
        marker = self.root / "executed.txt"
        path = self.write(
            "written.py",
            f'open({str(marker)!r}, "w").write("ran")\n',
        )
        self.assertEqual(plugins.audit_plugin_file(path), [])
        self.assertFalse(marker.exists())

    def test_audit_clean_file_and_missing_file(self):
        clean = self.write("clean.py", "from jihaz.modules.base import OSINTModule\nVALUE = 1\n")
        self.assertEqual(plugins.audit_plugin_file(clean), [])
        missing = self.root / "missing.py"
        warnings = plugins.audit_plugin_file(missing)
        self.assertEqual(len(warnings), 1)
        self.assertIn("not a readable file", warnings[0])


class MergeTests(unittest.TestCase):
    class _Core(OSINTModule):
        key = "core"
        name = "Core"
        description = "Core module."
        target_label = "TARGET"

        def run(self, ctx, target, options=None):
            return ModuleResult(key="core", target=target)

    class _Plugin(OSINTModule):
        key = "extra"
        name = "Extra"
        description = "Plugin module."
        target_label = "TARGET"

        def run(self, ctx, target, options=None):
            return ModuleResult(key="extra", target=target)

    def test_plugins_are_added_and_existing_keys_win(self):
        core = self._Core()
        extra = self._Plugin()
        override = self._Core()
        merged = plugins.merge_plugin_modules({"core": core}, [override, extra])
        self.assertIs(merged["core"], core)
        self.assertIs(merged["extra"], extra)
        self.assertEqual(set(merged), {"core", "extra"})

    def test_merge_does_not_mutate_input_and_handles_none(self):
        core = self._Core()
        original = {"core": core}
        plugins.merge_plugin_modules(original, [self._Plugin()])
        self.assertEqual(original, {"core": core})
        merged = plugins.merge_plugin_modules(None, [self._Plugin()])
        self.assertEqual(set(merged), {"extra"})
        self.assertIsInstance(merged["extra"], self._Plugin)

    def test_module_without_key_is_skipped(self):
        class NoKey(self._Plugin):
            key = ""

        self.assertEqual(plugins.merge_plugin_modules({}, [NoKey()]), {})


class LoadPluginTests(PluginTestCase):
    def test_load_plugin_module_returns_module_with_export(self):
        path = self.write("direct.py", _plugin_source("direct"))
        loaded = plugins.load_plugin_module(path)
        self.assertIsInstance(loaded.MODULE, OSINTModule)
        self.assertEqual(loaded.MODULE.key, "direct")

    def test_load_plugin_module_rejects_bad_paths(self):
        with self.assertRaises(PluginLoadError):
            plugins.load_plugin_module(self.root / "missing.py")
        text = self.write("notes.txt", "not python\n")
        with self.assertRaises(PluginLoadError):
            plugins.load_plugin_module(text)
        empty = self.root / "empty_pkg"
        empty.mkdir()
        with self.assertRaises(PluginLoadError):
            plugins.load_plugin_module(empty)

    def test_load_plugin_module_wraps_import_errors_with_path(self):
        path = self.write("boom.py", "raise ValueError('bad plugin')\n")
        with self.assertRaises(PluginLoadError) as caught:
            plugins.load_plugin_module(path)
        self.assertIn(str(path), str(caught.exception))
        self.assertIn("ValueError", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
