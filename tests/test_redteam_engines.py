"""Offline tests for the optional red-team/OSINT external engine adapters.

Covers the subfinder, assetfinder, amass, sherlock and theHarvester engines:
alias resolution, target validation, argv construction, artifact/log parsing,
unavailable-binary and exit-code behaviour, Tor wrapping and compatibility with
the existing external engine flow.  No network I/O is performed.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from support import FakeHttp
from jihaz import external
from jihaz.external import (
    ENGINES,
    TOOL_ALIASES,
    ExternalResult,
    ExternalToolError,
    build_command,
    preflight_tool,
    resolve_tool,
    target_finding,
    validate_target,
    wrap_for_tor,
)
from jihaz.modules.base import Finding
from jihaz.net import TorUnavailable
from jihaz.orchestrator import Orchestrator

NEW_ENGINES = ("subfinder", "assetfinder", "amass", "sherlock", "theharvester")
DOMAIN_ENGINES = ("subfinder", "assetfinder", "amass", "theharvester")

DOMAIN_LINES = (
    "www.example.com\n"
    "api.example.com\n"
    "www.example.com\n"
    "example.com\n"
    "not a domain\n"
    "evil.org\n"
)


class _CaseDirMixin:
    """Create a temporary case directory for each test."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.case = Path(self._tmp.name)

    def fake_find(self, tool: str) -> str:
        return f"/opt/bin/{resolve_tool(tool)}"


class AliasAndMetadataTests(unittest.TestCase):
    """Engine registration, aliases and target kinds."""

    def test_new_engines_are_registered_non_interactive(self):
        for key in NEW_ENGINES:
            with self.subTest(engine=key):
                meta = ENGINES[key]
                self.assertFalse(meta["interactive"])
                self.assertTrue(meta["label"])
                self.assertTrue(meta["description"])
                self.assertTrue(meta["binary"])
        self.assertEqual(ENGINES["sherlock"]["target_kind"], "username")
        for key in DOMAIN_ENGINES:
            self.assertEqual(ENGINES[key]["target_kind"], "domain")
        self.assertEqual(ENGINES["theharvester"]["binary"], ("theHarvester", "theharvester"))

    def test_every_engine_has_a_self_alias(self):
        for key in ENGINES:
            with self.subTest(engine=key):
                self.assertEqual(TOOL_ALIASES.get(key), key)

    def test_aliases_resolve_case_insensitively(self):
        expectations = {
            "subfinder": "subfinder",
            "SubFinder": "subfinder",
            "assetfinder": "assetfinder",
            "asset-finder": "assetfinder",
            "asset_finder": "assetfinder",
            "AMASS": "amass",
            "sherlock": "sherlock",
            "sherlock-project": "sherlock",
            "sherlock_project": "sherlock",
            "theHarvester": "theharvester",
            "the-harvester": "theharvester",
            "the_harvester": "theharvester",
            "Harvester": "theharvester",
        }
        for raw, expected in expectations.items():
            with self.subTest(raw=raw):
                self.assertEqual(resolve_tool(raw), expected)

    def test_unknown_engine_still_raises(self):
        for raw in ("nmap", "the-harvester-2", ""):
            with self.subTest(raw=raw):
                with self.assertRaises(ExternalToolError):
                    resolve_tool(raw)


class TargetValidationTests(unittest.TestCase):
    """validate_target/target_finding dispatch for the new engines."""

    def test_domain_engines_normalise_domains(self):
        for key in DOMAIN_ENGINES:
            with self.subTest(engine=key):
                self.assertEqual(validate_target(key, "  Example.COM. "), "example.com")
                self.assertEqual(validate_target(key, "https://Sub.Example.com/path"), "sub.example.com")
                with self.assertRaises(ValueError):
                    validate_target(key, "example.com; rm -rf /")

    def test_sherlock_validates_usernames(self):
        self.assertEqual(validate_target("sherlock", " @Alice_1 "), "Alice_1")
        with self.assertRaises(ValueError):
            validate_target("sherlock", "not a username")
        with self.assertRaises(ValueError):
            validate_target("sherlock", "user/../../etc")

    def test_existing_engine_target_validation_is_unchanged(self):
        self.assertEqual(validate_target("maigret", " Alice "), "Alice")
        self.assertEqual(validate_target("holehe", "User@Example.COM"), "user@example.com")
        self.assertEqual(validate_target("bbot", "Example.COM"), "example.com")
        self.assertEqual(validate_target("spiderfoot", ""), "127.0.0.1:5001")

    def test_target_finding_for_new_engines(self):
        for key in DOMAIN_ENGINES:
            with self.subTest(engine=key):
                finding = target_finding(key, "example.com")
                self.assertEqual(finding.etype, "domain")
                self.assertEqual(finding.value, "example.com")
                self.assertEqual(finding.source, "target")
        finding = target_finding("sherlock", "alice")
        self.assertEqual(finding.etype, "username")
        self.assertEqual(finding.value, "alice")


class BuildCommandTests(_CaseDirMixin, unittest.TestCase):
    """Safe argv construction for new and existing engines."""

    def _build(self, tool: str, target: str, **kwargs):
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            return build_command(tool, target, self.case, **kwargs)

    def test_subfinder_argv(self):
        cmd = self._build("subfinder", "Example.COM")
        self.assertEqual(
            cmd,
            [
                "/opt/bin/subfinder",
                "-d",
                "example.com",
                "-o",
                str(self.case / "subfinder.txt"),
                "-silent",
            ],
        )
        self.assertIsInstance(cmd, list)
        self.assertTrue(all(isinstance(part, str) for part in cmd))

    def test_assetfinder_argv(self):
        cmd = self._build("assetfinder", "Example.COM")
        self.assertEqual(cmd, ["/opt/bin/assetfinder", "--subs-only", "example.com"])

    def test_amass_argv_is_passive_and_bounded(self):
        cmd = self._build("amass", "Example.COM")
        self.assertEqual(
            cmd,
            [
                "/opt/bin/amass",
                "enum",
                "-passive",
                "-d",
                "example.com",
                "-o",
                str(self.case / "amass.txt"),
                "-timeout",
                "10",
                "-nocolor",
            ],
        )
        for dangerous in ("-active", "-brute", "-alts", "-w", "-aw"):
            self.assertNotIn(dangerous, cmd)

    def test_sherlock_argv_uses_single_username_output(self):
        cmd = self._build("sherlock", "@Alice_1")
        self.assertEqual(
            cmd,
            [
                "/opt/bin/sherlock",
                "Alice_1",
                "--timeout",
                "15",
                "--no-color",
                "--print-found",
                "--local",
                "--output",
                str(self.case / "sherlock.txt"),
            ],
        )
        self.assertNotIn("--browse", cmd)
        self.assertNotIn("--nsfw", cmd)

    def test_theharvester_argv(self):
        cmd = self._build("theHarvester", "Example.COM")
        self.assertEqual(
            cmd,
            ["/opt/bin/theharvester", "-d", "example.com", "-b", "all", "-l", "100"],
        )

    def test_shell_metacharacter_targets_are_rejected(self):
        for tool in ("subfinder", "assetfinder", "amass", "theharvester"):
            with self.subTest(tool=tool):
                for target in ("example.com; id", "example.com && id", "$(id)", "-d"):
                    with self.assertRaises(ValueError):
                        self._build(tool, target)
        with self.assertRaises(ValueError):
            self._build("sherlock", "alice;id")

    def test_invalid_target_kind_does_not_reach_a_shell(self):
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            with self.assertRaises(ValueError):
                build_command("subfinder", "bad domain", self.case)

    def test_existing_engine_commands_are_unchanged(self):
        case_path = str(self.case)
        self.assertEqual(
            self._build("maigret", "alice"),
            [
                "/opt/bin/maigret",
                "alice",
                "--html",
                "--json",
                "simple",
                "--folderoutput",
                case_path,
                "--no-color",
                "--no-progressbar",
            ],
        )
        self.assertEqual(
            self._build("holehe", "user@example.com"),
            [
                "/opt/bin/holehe",
                "user@example.com",
                "--only-used",
                "--no-color",
                "--no-clear",
                "-C",
            ],
        )
        self.assertEqual(
            self._build("bbot", "example.com"),
            [
                "/opt/bin/bbot",
                "-t",
                "example.com",
                "-p",
                "subdomain-enum",
                "-o",
                case_path,
                "-y",
                "--no-color",
            ],
        )
        self.assertEqual(self._build("ig-detective", "alice"), ["/opt/bin/ig-detective"])

    def test_bbot_preset_validation_still_applies(self):
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            with self.assertRaises(ExternalToolError):
                build_command("bbot", "example.com", self.case, options={"preset": "not-a-preset"})

    def test_spiderfoot_still_refuses_build_command(self):
        with self.assertRaises(ValueError):
            build_command("spiderfoot", "", self.case)


class ArtifactParsingTests(_CaseDirMixin, unittest.TestCase):
    """Parsers for new-engine artifacts and captured logs."""

    def _parse(self, tool: str, target: str):
        return external._parse_artifacts(tool, self.case, target, since=0.0)

    def test_subfinder_output_file(self):
        path = self.case / "subfinder.txt"
        path.write_text(DOMAIN_LINES + "[+] mail.example.com\n", encoding="utf-8")
        files, findings, errors = self._parse("subfinder", "example.com")
        self.assertEqual([Path(item) for item in files], [path])
        self.assertEqual(errors, [])
        values = {finding.value for finding in findings}
        self.assertEqual(values, {"www.example.com", "api.example.com", "mail.example.com"})
        for finding in findings:
            self.assertEqual(finding.etype, "subdomain")
            self.assertEqual(finding.source, "subfinder")
            self.assertEqual(finding.confidence, "medium")
            self.assertNotIn("evil.org", finding.value)

    def test_amass_output_file_tolerates_verbose_lines(self):
        path = self.case / "amass.txt"
        path.write_text(
            "\x1b[32m[INF]\x1b[0m Starting passive enumeration\n"
            "[+] api.example.com  (1.2.3.4)\n"
            "mail.example.com.\n"
            "example.com\n"
            "unrelated.example.org\n",
            encoding="utf-8",
        )
        _, findings, errors = self._parse("amass", "example.com")
        self.assertEqual(errors, [])
        self.assertEqual({finding.value for finding in findings}, {"api.example.com", "mail.example.com"})
        self.assertTrue(all(finding.source == "amass" for finding in findings))

    def test_assetfinder_log_skips_headers_and_banners(self):
        path = self.case / "assetfinder.log"
        path.write_text(
            "$ /opt/bin/assetfinder --subs-only example.com\n"
            "# started 2026-01-01T00:00:00Z  cwd=/tmp/case\n"
            "www.example.com\n"
            "[*] banner mentioning example.com\n"
            "sub.example.com\r\n"
            "# finished 2026-01-01T00:00:01Z  exit=0\n",
            encoding="utf-8",
        )
        _, findings, errors = self._parse("assetfinder", "example.com")
        self.assertEqual(errors, [])
        self.assertEqual({finding.value for finding in findings}, {"www.example.com", "sub.example.com"})
        self.assertTrue(all(finding.source == "assetfinder" for finding in findings))

    def test_sherlock_output_file_parses_only_urls(self):
        path = self.case / "sherlock.txt"
        path.write_text(
            "https://github.com/alice\n"
            "https://twitter.com/alice\n"
            "https://github.com/alice\n"
            "[*] Sherlock banner\n"
            "not-a-url\n"
            "Total Websites Username Detected On : 2\n",
            encoding="utf-8",
        )
        _, findings, errors = self._parse("sherlock", "alice")
        self.assertEqual(errors, [])
        self.assertEqual(
            {finding.value for finding in findings},
            {
                "https://github.com/alice",
                "https://twitter.com/alice",
            },
        )
        for finding in findings:
            self.assertEqual(finding.etype, "profile")
            self.assertEqual(finding.source, "sherlock")
            self.assertIn("alice", finding.detail)

    def test_theharvester_log_parses_emails_and_target_subdomains(self):
        path = self.case / "theharvester.log"
        path.write_text(
            "$ /opt/bin/theHarvester -d example.com -b all -l 100\n"
            "[*] Target: example.com\n"
            "[+] Emails found:\n"
            "alice@example.com\n"
            "carol@mail2.example.com\n"
            "[+] Hosts found:\n"
            "sub.example.com:1.2.3.4\n"
            "mail.example.com\n"
            "example.com\n"
            "unrelated.example.org\n"
            "# finished 2026-01-01T00:00:01Z  exit=0\n",
            encoding="utf-8",
        )
        _, findings, errors = self._parse("theharvester", "example.com")
        self.assertEqual(errors, [])
        emails = {finding.value for finding in findings if finding.etype == "email"}
        subdomains = {finding.value for finding in findings if finding.etype == "subdomain"}
        self.assertEqual(emails, {"alice@example.com", "carol@mail2.example.com"})
        self.assertEqual(subdomains, {"sub.example.com", "mail.example.com"})
        self.assertTrue(all(finding.source == "theharvester" for finding in findings))

    def test_missing_artifacts_degrade_gracefully(self):
        for tool in NEW_ENGINES:
            with self.subTest(tool=tool):
                files, findings, errors = self._parse(tool, "alice" if tool == "sherlock" else "example.com")
                self.assertEqual(files, [])
                self.assertEqual(findings, [])
                self.assertEqual(errors, [])

    def test_unreadable_artifact_is_reported(self):
        missing = self.case / "does-not-exist.txt"
        findings, errors = external._parse_subdomain_output([missing], "example.com", "subfinder")
        self.assertEqual(findings, [])
        self.assertTrue(errors)
        self.assertIn("unreadable", errors[0])
        findings, errors = external._parse_sherlock_profiles([missing], "alice")
        self.assertEqual(findings, [])
        self.assertTrue(errors)
        findings, errors = external._parse_theharvester_output([missing], "example.com")
        self.assertEqual(findings, [])
        self.assertTrue(errors)


class UnavailableToolTests(_CaseDirMixin, unittest.TestCase):
    """Missing binaries are reported clearly and never auto-installed."""

    def test_available_tools_reports_missing_new_engine(self):
        with mock.patch.object(external, "find_tool", return_value=None):
            rows = {item["name"]: item for item in external.available_tools(versions=False)}
        self.assertIn("theharvester", rows)
        self.assertFalse(rows["theharvester"]["available"])
        self.assertEqual(rows["theharvester"]["target_label"], "DOMAIN")
        self.assertTrue(rows["theharvester"]["needs_target"])
        self.assertFalse(rows["theharvester"]["interactive"])

    def test_preflight_missing_theharvester_mentions_both_binaries(self):
        with mock.patch.object(external, "find_tool", return_value=None):
            with self.assertRaises(ExternalToolError) as ctx:
                preflight_tool("theHarvester")
        message = str(ctx.exception)
        self.assertIn("theHarvester", message)
        self.assertIn("theharvester", message)
        self.assertIn("Nothing was installed automatically", message)

    def test_preflight_missing_sherlock_and_subfinder(self):
        with mock.patch.object(external, "find_tool", return_value=None):
            for tool in ("subfinder", "assetfinder", "amass", "sherlock"):
                with self.subTest(tool=tool):
                    with self.assertRaises(ExternalToolError):
                        preflight_tool(tool)

    def test_build_command_raises_when_binary_is_missing(self):
        with mock.patch.object(external, "find_tool", return_value=None):
            for tool in NEW_ENGINES:
                with self.subTest(tool=tool):
                    with self.assertRaises(ExternalToolError):
                        build_command(tool, "alice" if tool == "sherlock" else "example.com", self.case)

    def test_available_tools_includes_all_new_engines(self):
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            rows = {item["name"]: item for item in external.available_tools(versions=False)}
        for key in NEW_ENGINES:
            with self.subTest(engine=key):
                self.assertTrue(rows[key]["available"])
                self.assertTrue(rows[key]["path"])


class RunExternalToolTests(_CaseDirMixin, unittest.TestCase):
    """run_external_tool success, parsing and exit-code mapping for new engines."""

    def _run(self, tool: str, target: str, *, exit_code: int = 0, writer=None, http=None):
        case = SimpleNamespace(path=self.case)

        def fake_stream(cmd, *, cwd, log_path, console=None, echo=False):
            if writer is not None:
                writer(Path(cwd), cmd)
            return exit_code

        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            with mock.patch.object(external, "_stream_command", side_effect=fake_stream):
                return external.run_external_tool(case, tool, target, http=http)

    def test_subfinder_success_finds_target_and_subdomains(self):
        def writer(cwd: Path, _cmd):
            (cwd / "subfinder.txt").write_text("www.example.com\napi.example.com\n", encoding="utf-8")

        result = self._run("subfinder", "example.com", writer=writer)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.log_path, str(self.case / "subfinder.log"))
        self.assertEqual(result.artifacts, [str(self.case / "subfinder.txt")])
        self.assertIn("-o", result.command)
        self.assertEqual(
            {finding.value for finding in result.findings},
            {"example.com", "www.example.com", "api.example.com"},
        )
        self.assertIn("COMMAND ::", "\n".join(result.sections["TOOL"]))
        self.assertIn("completed", "\n".join(result.sections["RESULT"]))

    def test_assetfinder_parses_captured_log(self):
        def writer(cwd: Path, _cmd):
            (cwd / "assetfinder.log").write_text(
                "$ /opt/bin/assetfinder --subs-only example.com\n"
                "# started now\n"
                "sub.example.com\n"
                "# finished now  exit=0\n",
                encoding="utf-8",
            )

        result = self._run("assetfinder", "example.com", writer=writer)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.artifacts, [str(self.case / "assetfinder.log")])
        self.assertEqual(
            {finding.value for finding in result.findings},
            {"example.com", "sub.example.com"},
        )

    def test_sherlock_success_parses_claimed_profiles(self):
        def writer(cwd: Path, _cmd):
            (cwd / "sherlock.txt").write_text(
                "https://github.com/alice\nTotal Websites Username Detected On : 1\n",
                encoding="utf-8",
            )

        result = self._run("sherlock", "@alice", writer=writer)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.target, "alice")
        self.assertEqual(result.artifacts, [str(self.case / "sherlock.txt")])
        self.assertEqual(
            {finding.value for finding in result.findings},
            {"alice", "https://github.com/alice"},
        )

    def test_theharvester_success_parses_log(self):
        def writer(cwd: Path, _cmd):
            (cwd / "theharvester.log").write_text(
                "[*] Target: example.com\n"
                "alice@example.com\n"
                "sub.example.com:1.2.3.4\n",
                encoding="utf-8",
            )

        result = self._run("theHarvester", "example.com", writer=writer)
        self.assertEqual(result.status, "ok")
        self.assertEqual(
            {(finding.etype, finding.value) for finding in result.findings},
            {
                ("domain", "example.com"),
                ("email", "alice@example.com"),
                ("subdomain", "sub.example.com"),
            },
        )

    def test_nonzero_exit_marks_failed_and_reports_code(self):
        result = self._run("subfinder", "example.com", exit_code=2)
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.exit_code, 2)
        self.assertTrue(any("exited with code 2" in error for error in result.errors))
        self.assertIn("exit", "\n".join(result.sections["RESULT"]))
        self.assertIn("domain", {finding.etype for finding in result.findings})

    def test_interrupted_exit_code_marks_failed(self):
        result = self._run("amass", "example.com", exit_code=130)
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.exit_code, 130)
        self.assertTrue(any("interrupted by the operator" in error for error in result.errors))

    def test_parse_error_marks_partial_and_is_reported(self):
        case = SimpleNamespace(path=self.case)
        bad = self.case / "subfinder.txt"
        bad.mkdir()  # a directory cannot be read as a text artifact
        with mock.patch.object(external, "_recent_artifacts", return_value=[bad]):
            with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
                with mock.patch.object(external, "_stream_command", return_value=0):
                    result = external.run_external_tool(case, "subfinder", "example.com")
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("unreadable" in error for error in result.errors))

    def test_launch_failure_is_mapped_to_failed_result(self):
        case = SimpleNamespace(path=self.case)
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            with mock.patch.object(
                external, "_stream_command", side_effect=ExternalToolError("failed to launch boom")
            ):
                result = external.run_external_tool(case, "sherlock", "alice")
        self.assertEqual(result.status, "failed")
        self.assertTrue(any("failed to launch boom" in error for error in result.errors))

    def test_existing_engines_still_run_through_the_same_flow(self):
        def writer(cwd: Path, _cmd):
            (cwd / "holehe_results.csv").write_text(
                "name,domain,exists,emailrecovery,phoneNumber\n"
                "Example,example.com,true,None,None\n",
                encoding="utf-8",
            )

        result = self._run("holehe", "user@example.com", writer=writer)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.target, "user@example.com")
        self.assertIn("user@example.com", {finding.value for finding in result.findings})


class TorWrappingTests(_CaseDirMixin, unittest.TestCase):
    """New engines are wrapped/refused consistently with the existing engines."""

    def test_tor_prefix_wraps_new_engine_command(self):
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            cmd = build_command("subfinder", "example.com", self.case)
        with mock.patch.object(external.shutil, "which", return_value="/usr/bin/proxychains4"):
            wrapped = wrap_for_tor(cmd, FakeHttp(tor_enabled=True), tool="subfinder")
        self.assertEqual(wrapped[:3], ["proxychains4", "-q", "/opt/bin/subfinder"])
        self.assertEqual(wrapped[3:], cmd[1:])

    def test_tor_without_proxychains_refuses_new_engine(self):
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            cmd = build_command("amass", "example.com", self.case)
        with mock.patch.object(external.shutil, "which", return_value=None):
            with self.assertRaises(TorUnavailable):
                wrap_for_tor(cmd, FakeHttp(tor_enabled=True), tool="amass")
            with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
                with self.assertRaises(TorUnavailable):
                    preflight_tool("amass", http=FakeHttp(tor_enabled=True))

    def test_tor_disabled_does_not_wrap(self):
        with mock.patch.object(external, "find_tool", side_effect=self.fake_find):
            cmd = build_command("sherlock", "alice", self.case)
        self.assertEqual(wrap_for_tor(cmd, FakeHttp(tor_enabled=False), tool="sherlock"), cmd)
        self.assertEqual(wrap_for_tor(cmd, None, tool="sherlock"), cmd)


class OrchestratorCompatibilityTests(unittest.TestCase):
    """The generic ExternalResult -> ModuleResult conversion accepts new engines."""

    def test_external_result_converts_for_new_engine(self):
        orch = Orchestrator.__new__(Orchestrator)
        ext = ExternalResult(
            tool="subfinder",
            target="example.com",
            status="partial",
            exit_code=0,
            log_path="/tmp/case/subfinder.log",
            artifacts=["/tmp/case/subfinder.txt"],
            findings=[
                Finding("domain", "example.com", "target"),
                Finding("subdomain", "www.example.com", "subfinder"),
            ],
            errors=["one parse issue"],
            sections={"TOOL": ["Subfinder target :: example.com"]},
            command=["/opt/bin/subfinder", "-d", "example.com"],
        )
        result = orch._external_to_module_result("subfinder", "example.com", ext)
        self.assertEqual(result.key, "subfinder")
        self.assertEqual(result.title, "Subfinder: example.com")
        self.assertEqual(result.status, "partial")
        self.assertEqual(len(result.findings), 2)
        self.assertEqual(result.errors, ["one parse issue"])
        self.assertEqual(result.sections["TOOL"], ["Subfinder target :: example.com"])
        self.assertEqual(result.raw["tool"], "subfinder")
        self.assertEqual(result.raw["artifacts"], ["/tmp/case/subfinder.txt"])

    def test_existing_external_engine_metadata_is_intact(self):
        for key in ("maigret", "holehe", "bbot", "ig-detective", "spiderfoot"):
            with self.subTest(engine=key):
                self.assertIn(key, ENGINES)
                self.assertIn(key, TOOL_ALIASES)

    def test_available_tools_lists_all_engines(self):
        with mock.patch.object(external, "find_tool", return_value=None):
            names = {item["name"] for item in external.available_tools(versions=False)}
        self.assertTrue(set(ENGINES).issubset(names))
        self.assertTrue(set(NEW_ENGINES).issubset(names))


if __name__ == "__main__":
    unittest.main()
