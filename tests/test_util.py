"""Tests for jihaz.util: sanitisation, validation, path safety and formatting."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz import util


class TextSanitisationTests(unittest.TestCase):
    def test_strip_ansi_removes_sequences_and_control_characters(self):
        self.assertEqual(util.strip_ansi("\x1b[31mred\x1b[0m"), "red")
        self.assertEqual(util.strip_ansi("tab\there\x00\x08"), "tabhere")
        self.assertEqual(util.strip_ansi("a\tb\nc"), "abc")
        self.assertEqual(util.strip_ansi(None), "")

    def test_slugify_strips_ansi_and_traversal(self):
        self.assertEqual(util.slugify("\x1b[31m../../etc/passwd\x1b[0m"), "etc_passwd")
        self.assertEqual(util.slugify("../../etc/passwd"), "etc_passwd")
        self.assertEqual(util.slugify("Hello World"), "Hello_World")
        self.assertEqual(util.slugify("a/b\\c"), "a_b_c")
        self.assertEqual(util.slugify(".."), "target")
        self.assertEqual(util.slugify("  "), "target")
        self.assertEqual(util.slugify(None), "target")
        self.assertEqual(util.slugify(""), "target")
        self.assertEqual(util.slugify("!!!", default="fallback"), "fallback")

    def test_slugify_is_always_a_single_safe_component(self):
        nasty = "\x1b[2J\x1b[H../..//\x00\x07 hello\tworld\r\n"
        value = util.slugify(nasty, maxlen=12)
        self.assertTrue(value)
        self.assertNotIn("/", value)
        self.assertNotIn("\\", value)
        self.assertNotIn("..", value)
        self.assertNotIn(" ", value)
        self.assertNotIn("\x1b", value)
        self.assertNotIn("\x00", value)
        self.assertLessEqual(len(value), 12)
        self.assertNotIn(value[0], "._-")

    def test_slugify_maxlen_and_trim(self):
        self.assertEqual(len(util.slugify("a" * 100, maxlen=10)), 10)
        self.assertEqual(util.slugify("abc___def", maxlen=4), "abc")
        self.assertEqual(util.slugify("-leading-and-trailing-"), "leading-and-trailing")

    def test_html_escape(self):
        self.assertEqual(util.html_escape(None), "")
        self.assertEqual(util.html_escape('<a href="x">&\'</a>'), "&lt;a href=&quot;x&quot;&gt;&amp;&#x27;&lt;/a&gt;")
        self.assertEqual(util.html_escape(123), "123")

    def test_json_for_script_cannot_break_out_of_script(self):
        payload = {
            "html": "</script><script>alert(1)</script>",
            "closing": "</SCRIPT >",
            "comment": "<!--",
            "amp": "a&b>c<d",
            "seps": "\u2028\u2029",
            "nested": {"x": ["</script>", 1, None, True]},
        }
        text = util.json_for_script(payload)
        self.assertNotIn("</script>", text)
        self.assertNotIn("</SCRIPT>", text)
        self.assertNotIn("<", text)
        self.assertNotIn(">", text)
        self.assertNotIn("&", text)
        self.assertEqual(json.loads(text), payload)
        self.assertEqual(util.json_for_script(None), "null")

    def test_truncate(self):
        self.assertEqual(util.truncate("abcdef", 6), "abcdef")
        self.assertEqual(util.truncate("abcdef", 5), "abcd…")
        self.assertEqual(util.truncate("abcdef", 5, suffix="..."), "ab...")
        self.assertEqual(util.truncate("abcdef", 2, suffix="..."), "ab")
        self.assertEqual(util.truncate("abcdef", 0), "")
        self.assertEqual(util.truncate(None, 10), "")
        self.assertEqual(util.truncate(123456, 4), "123…")

    def test_human_int(self):
        self.assertEqual(util.human_int(1234567), "1,234,567")
        self.assertEqual(util.human_int("not-a-number"), "not-a-number")
        self.assertEqual(util.human_int(None), "None")


class ValidationTests(unittest.TestCase):
    def test_normalize_domain_accepts_normal_inputs(self):
        self.assertEqual(util.normalize_domain("Example.COM"), "example.com")
        self.assertEqual(util.normalize_domain(" sub.example.co.uk "), "sub.example.co.uk")
        self.assertEqual(util.normalize_domain("https://Example.COM/path?q=1"), "example.com")
        self.assertEqual(util.normalize_domain("user@example.com"), "example.com")
        self.assertEqual(util.normalize_domain("example.com:8443"), "example.com")
        self.assertEqual(util.normalize_domain("example.com."), "example.com")
        self.assertEqual(util.normalize_domain("example.xn--p1ai"), "example.xn--p1ai")

    def test_normalize_domain_idn_to_punycode(self):
        self.assertEqual(util.normalize_domain("пример.рф"), "xn--e1afmkfd.xn--p1ai")
        self.assertEqual(util.normalize_domain("\x1b[31mПример.РФ\x1b[0m"), "xn--e1afmkfd.xn--p1ai")

    def test_normalize_domain_rejects_bad_input(self):
        for bad in (
            "", None, "localhost", "exa mple.com", "-bad.com", "bad-.com", "a..b.com",
            "1.2.3.4", "exa_mple.com", "example", "x" * 64 + ".com", "a" * 254,
            "https://", "http://",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                util.normalize_domain(bad)
        self.assertFalse(util.is_domain("localhost"))
        self.assertTrue(util.is_domain("example.com"))

    def test_normalize_email(self):
        self.assertEqual(util.normalize_email("  Alice@Example.COM "), "alice@example.com")
        self.assertEqual(util.normalize_email("a.b+tag@sub.example.co.uk"), "a.b+tag@sub.example.co.uk")
        for bad in ("", None, "not-an-email", "a@b", "a@b.c", "a b@c.com", "a@@b.com"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                util.normalize_email(bad)

    def test_normalize_username(self):
        self.assertEqual(util.normalize_username("@Alice"), "Alice")
        self.assertEqual(util.normalize_username("  @alice_1.2-x  "), "alice_1.2-x")
        self.assertEqual(util.normalize_username("a"), "a")
        for bad in ("", "@", "bad user", "bad/user", "a" * 65):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                util.normalize_username(bad)

    def test_parse_ip(self):
        self.assertEqual(str(util.parse_ip("8.8.8.8")), "8.8.8.8")
        self.assertEqual(str(util.parse_ip(" 2001:4860:4860::8888 ")), "2001:4860:4860::8888")
        self.assertEqual(str(util.parse_ip("[::1]")), "::1")
        for bad in ("", None, "999.1.1.1", "example.com", "1.2.3", "8.8.8.8/24"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                util.parse_ip(bad)

    def test_is_public_ip(self):
        for public in ("8.8.8.8", "93.184.216.34", "1.1.1.1", "2001:4860:4860::8888", "2606:4700:4700::1111"):
            with self.subTest(public=public):
                self.assertTrue(util.is_public_ip(public))
        for non_public in (
            "10.0.0.1", "172.16.0.1", "192.168.1.1",           # RFC1918
            "100.64.0.1", "100.127.255.254",                    # CGNAT 100.64/10
            "169.254.1.1",                                      # link-local
            "127.0.0.1", "::1",                                 # loopback
            "0.0.0.0", "224.0.0.1", "240.0.0.1",               # unspecified/multicast/reserved
            "fc00::1", "fd00::1", "fe80::1", "ff02::1",        # IPv6 ULA/link-local/multicast
            "not-an-ip", None,
        ):
            with self.subTest(non_public=non_public):
                self.assertFalse(util.is_public_ip(non_public))

    def test_validate_http_url(self):
        self.assertEqual(util.validate_http_url("https://example.com"), "https://example.com/")
        self.assertEqual(
            util.validate_http_url("HTTPS://Example.com/a?b=1#frag"),
            "https://Example.com/a?b=1#frag",
        )
        self.assertEqual(
            util.validate_http_url("\x1b[31mhttps://example.com/x\x1b[0m"), "https://example.com/x"
        )
        self.assertEqual(util.validate_http_url("http://example.com"), "http://example.com/")
        with self.assertRaises(ValueError):
            util.validate_http_url("http://example.com", allowed_schemes=("https",))
        for bad in ("ftp://example.com", "javascript:alert(1)", "https:///no-host", "not a url", "", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                util.validate_http_url(bad)


class PathSafetyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name) / "base"
        self.base.mkdir()

    def test_safe_join_normal(self):
        joined = util.safe_join(self.base, "a.txt")
        self.assertEqual(joined, (self.base / "a.txt").resolve())
        self.assertEqual(util.safe_join(self.base), self.base.resolve())
        self.assertEqual(util.safe_join(self.base, "", None, "b.txt"), (self.base / "b.txt").resolve())

    def test_safe_join_rejects_absolute_and_parent_components(self):
        for parts in (("/etc/passwd",), ("..",), ("../x",), ("a", "..", ".."), ("sub/file",)):
            with self.subTest(parts=parts), self.assertRaises(util.PathSafetyError):
                util.safe_join(self.base, *parts)
        self.assertTrue(issubclass(util.PathSafetyError, ValueError))

    def test_safe_join_rejects_symlink_escape(self):
        outside = Path(self._tmp.name) / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("do not escape", encoding="utf-8")
        link = self.base / "link"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError as exc:  # pragma: no cover - environments without symlink support
            self.skipTest(f"symlinks unavailable: {exc}")
        with self.assertRaises(util.PathSafetyError):
            util.safe_join(self.base, "link")
        with self.assertRaises(util.PathSafetyError):
            util.safe_join(self.base, "link", "secret.txt")
        self.assertEqual((outside / "secret.txt").read_text(encoding="utf-8"), "do not escape")

    def test_atomic_write_creates_parents_and_replaces(self):
        target = self.base / "nested" / "dir" / "file.txt"
        util.atomic_write(target, "first")
        self.assertEqual(target.read_text(encoding="utf-8"), "first")
        util.atomic_write(target, "second — ünïcode")
        self.assertEqual(target.read_text(encoding="utf-8"), "second — ünïcode")
        leftovers = [p.name for p in target.parent.iterdir() if p.name.startswith(".tmp-")]
        self.assertEqual(leftovers, [])
        self.assertEqual(target.read_text(encoding="utf-8"), "second — ünïcode")

    def test_atomic_write_leaves_no_temp_file_on_failure(self):
        target = self.base / "file.txt"
        original = util.os.replace
        calls: list[object] = []

        def failing_replace(src, dst):
            calls.append((src, dst))
            raise OSError("simulated replace failure")

        with mock.patch.object(util.os, "replace", side_effect=failing_replace):
            with self.assertRaises(OSError):
                util.atomic_write(target, "data")
        self.assertTrue(calls)
        self.assertFalse(target.exists())
        leftovers = [p.name for p in self.base.iterdir() if p.name.startswith(".tmp-")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
