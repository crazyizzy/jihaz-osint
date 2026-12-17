"""Tests for jihaz.scope: non-interactive refusal, assume_yes, require=False."""
from __future__ import annotations

import io
import sys
import unittest
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz import scope
from jihaz.scope import BANNER, ScopeNotConfirmed, confirm_scope, require_scope


class _TTYStringIO(io.StringIO):
    """StringIO that pretends to be an interactive terminal."""

    def isatty(self) -> bool:
        return True


class _StubConsole:
    def __init__(self):
        self.printed: list[str] = []

    def print(self, *args, **kwargs):
        self.printed.append(" ".join(str(arg) for arg in args))


class ScopeTests(unittest.TestCase):
    def test_non_tty_without_assume_yes_returns_false(self):
        fake_stdin = io.StringIO("YES\n")  # content must never be consumed non-interactively
        with mock.patch.object(sys, "stdin", fake_stdin):
            self.assertFalse(confirm_scope("example.com"))
        self.assertEqual(fake_stdin.tell(), 0)

    def test_console_none_assume_yes_passes(self):
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            self.assertTrue(confirm_scope("example.com", assume_yes=True))
            self.assertTrue(confirm_scope("example.com", require=False, module="domain"))
            self.assertTrue(confirm_scope("example.com", require=False, assume_yes=True))

    def test_require_false_passes_even_non_interactive(self):
        with mock.patch.object(sys, "stdin", io.StringIO("no\n")):
            self.assertTrue(confirm_scope("example.com", require=False))

    def test_require_scope_raises_without_confirmation(self):
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            with self.assertRaises(ScopeNotConfirmed) as ctx:
                require_scope("example.com", module="domain")
        self.assertIn("authorization not confirmed", str(ctx.exception))
        self.assertIn("example.com", str(ctx.exception))

    def test_require_scope_passes_with_assume_yes_and_require_false(self):
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            require_scope("example.com", assume_yes=True)
            require_scope("example.com", require=False)

    def test_interactive_stdin_yes_and_no(self):
        for answer, expected in (("YES\n", True), ("y\n", True), ("no\n", False), ("\n", False)):
            with self.subTest(answer=answer):
                fake_stdin = _TTYStringIO(answer)
                with (
                    mock.patch.object(sys, "stdin", fake_stdin),
                    mock.patch("builtins.print") as printed,
                ):
                    self.assertIs(confirm_scope("example.com", module="domain"), expected)
                self.assertTrue(printed.called)
                printed_text = " ".join(str(call.args[0]) for call in printed.call_args_list if call.args)
                self.assertIn("AUTHORIZED USE ONLY", BANNER)
                self.assertIn("AUTHORIZED USE ONLY", printed_text)

    def test_rich_console_path_uses_prompt(self):
        console = _StubConsole()
        with mock.patch("rich.prompt.Prompt.ask", return_value="yes") as ask:
            self.assertTrue(confirm_scope("example.com", module="domain", console=console))
        self.assertTrue(ask.called)
        with mock.patch("rich.prompt.Prompt.ask", return_value="no"):
            self.assertFalse(confirm_scope("example.com", console=console))
        with mock.patch("rich.prompt.Prompt.ask", return_value="YES"):
            self.assertTrue(confirm_scope("example.com", console=console, assume_yes=False))

    def test_console_prompt_failure_returns_false(self):
        console = _StubConsole()
        with mock.patch("rich.prompt.Prompt.ask", side_effect=RuntimeError("no prompt")):
            self.assertFalse(confirm_scope("example.com", console=console))

    def test_banner_content_and_scope_note(self):
        self.assertIn("AUTHORIZED USE ONLY", scope.BANNER)
        self.assertIn("authorized", scope.BANNER.lower())


if __name__ == "__main__":
    unittest.main()
