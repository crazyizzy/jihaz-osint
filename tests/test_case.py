"""Tests for jihaz.case: unsafe names, sanitisation, uniqueness, delete and wipe."""
from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz.case import Case, CaseManager
from jihaz.config import Config
from jihaz.db import IntelDB
from jihaz.util import PathSafetyError

SAFE_CASE_NAME = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")


class CaseTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.base = self.tmp / "cases"
        self.config = Config(base_dir=self.base, rate_limit=0)
        self.db = IntelDB(self.config.db_path)
        self.mgr = CaseManager(self.config, self.db)

    def make_case(self, module="username", target="alice", **kwargs) -> Case:
        with mock.patch("jihaz.case.now_stamp", return_value="20240101_000000"):
            return self.mgr.create(module, target, **kwargs)


class CaseNameSafetyTests(CaseTestCase):
    def test_case_path_rejects_unsafe_names(self):
        for name in (
            "../evil", "..", ".", "a/b", "a\\b", "/etc/passwd", ".hidden", "-dash",
            "with space", "", "x" * 121, "a\x00b", "a\nb", None, 123,
        ):
            with self.subTest(name=name), self.assertRaises(PathSafetyError):
                self.mgr.case_path(name)
        self.assertTrue(issubclass(PathSafetyError, ValueError))

    def test_case_path_accepts_safe_names(self):
        path = self.mgr.case_path("case-1.v2")
        self.assertEqual(path, (self.base / "case-1.v2").resolve())
        self.assertEqual(path.parent, self.base.resolve())

    def test_create_sanitizes_ansi_traversal_and_spaces(self):
        target = "\x1b[31m../../etc/passwd\x1b[0m"
        case = self.make_case("user name", target)
        self.assertEqual(case.name, "user_name_etc_passwd_20240101_000000")
        self.assertRegex(case.name, SAFE_CASE_NAME)
        self.assertNotIn("..", case.name)
        self.assertNotIn("/", case.name)
        self.assertNotIn("\x1b", case.name)
        # The directory is directly under base_dir, never a traversal.
        self.assertEqual(case.path.parent, self.base.resolve())
        self.assertTrue(case.path.is_dir())
        self.assertTrue(str(case.path.resolve()).startswith(str(self.base.resolve())))
        # Raw operator target is preserved in metadata for traceability.
        self.assertEqual(case.target, target)
        row = self.db.get_case(case.name)
        self.assertEqual(row["target"], target)
        self.assertTrue(row["scope_note"] == "")

    def test_create_with_blank_sanitized_target_uses_default(self):
        case = self.make_case("mod", "\x1b[31m../..\x1b[0m")
        self.assertEqual(case.name, "mod_target_20240101_000000")

    def test_create_rejects_unsafe_explicit_case_name(self):
        with self.assertRaises(PathSafetyError):
            self.make_case("mod", "target", case_name="../escape")
        self.assertEqual([p.name for p in self.base.iterdir() if p.is_dir()], [])

    def test_create_accepts_safe_explicit_case_name(self):
        case = self.make_case("mod", "target", case_name="custom.case-1", authorized=True, scope_note="note")
        self.assertEqual(case.name, "custom.case-1")
        self.assertTrue((self.base / "custom.case-1").is_dir())
        row = self.db.get_case("custom.case-1")
        self.assertEqual(row["authorized"], 1)
        self.assertEqual(row["scope_note"], "note")
        self.assertTrue(case.authorized)

    def test_create_generates_unique_names(self):
        first = self.make_case("mod", "target")
        second = self.make_case("mod", "target")
        third = self.make_case("mod", "target")
        self.assertEqual(first.name, "mod_target_20240101_000000")
        self.assertEqual(second.name, "mod_target_20240101_000000_2")
        self.assertEqual(third.name, "mod_target_20240101_000000_3")
        names = {p.name for p in self.base.iterdir() if p.is_dir()}
        self.assertEqual(names, {first.name, second.name, third.name})

    def test_create_avoids_existing_legacy_directory(self):
        legacy = self.base / "mod_target_20240101_000000"
        legacy.mkdir(parents=True)
        case = self.make_case("mod", "target")
        self.assertEqual(case.name, "mod_target_20240101_000000_2")
        self.assertTrue(legacy.is_dir())
        self.assertTrue(case.path.is_dir())


class CaseOpenListDeleteTests(CaseTestCase):
    def test_open_existing_case(self):
        case = self.make_case("ip", "8.8.8.8", authorized=True, scope_note="ticket")
        opened = self.mgr.open(case.name)
        self.assertIsNotNone(opened)
        self.assertEqual(opened.name, case.name)
        self.assertEqual(opened.path, case.path)
        self.assertEqual(opened.module, "ip")
        self.assertEqual(opened.target, "8.8.8.8")
        self.assertTrue(opened.authorized)
        self.assertEqual(opened.scope_note, "ticket")
        self.assertEqual(opened.created_at, case.created_at)

    def test_open_missing_and_unsafe_returns_none(self):
        self.assertIsNone(self.mgr.open("missing_case"))
        self.assertIsNone(self.mgr.open("../escape"))
        self.assertIsNone(self.mgr.open("a/b"))

    def test_open_legacy_directory_without_db_row(self):
        legacy = self.base / "legacy_case"
        legacy.mkdir()
        opened = self.mgr.open("legacy_case")
        self.assertIsNotNone(opened)
        self.assertEqual(opened.name, "legacy_case")
        self.assertEqual(opened.path, legacy.resolve())
        self.assertEqual(opened.module, "")
        self.assertEqual(opened.created_at, "")

    def test_delete_removes_case_directory_and_db_rows(self):
        case = self.make_case("mod", "target")
        self.db.add_entity(case.name, "ip", "8.8.8.8", "src")
        self.db.add_run(
            case.name, "mod", "target", status="ok",
            started_at="x", finished_at="y",
        )
        self.assertTrue(self.mgr.delete(case.name))
        self.assertFalse(case.path.exists())
        self.assertIsNone(self.db.get_case(case.name))
        self.assertEqual(self.db.entities_for_case(case.name), [])
        self.assertEqual(self.db.runs_for_case(case.name), [])

    def test_delete_rejects_unsafe_name(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep", encoding="utf-8")
        self.assertFalse(self.mgr.delete("../outside"))
        self.assertTrue((outside / "keep.txt").exists())

    def test_case_write_text_and_subdir_are_path_checked(self):
        case = self.make_case("mod", "target")
        written = case.write_text("note.txt", "hello")
        self.assertEqual(written.read_text(encoding="utf-8"), "hello")
        sub = case.subdir("sub")
        self.assertEqual(sub, (case.path / "sub").resolve())
        self.assertTrue(sub.is_dir())
        with self.assertRaises(PathSafetyError):
            case.write_text("../escape.txt", "no")
        with self.assertRaises(PathSafetyError):
            case.write_text("nested/file.txt", "no")
        with self.assertRaises(PathSafetyError):
            case.subdir("../escape")
        self.assertFalse((case.path.parent / "escape.txt").exists())

    def test_list_cases_legacy_fallback_when_db_empty(self):
        for name in ("legacy_b", "legacy_a"):
            (self.base / name).mkdir()
        time.sleep(0.01)
        os.utime(self.base / "legacy_b", (time.time() + 10, time.time() + 10))
        rows = self.mgr.list_cases(10)
        self.assertEqual([row["name"] for row in rows], ["legacy_b", "legacy_a"])
        self.assertTrue(all(row["status"] == "legacy" for row in rows))


class WipeAllTests(CaseTestCase):
    def test_wipe_all_removes_every_case_directory_beyond_twenty(self):
        legacy_dirs = []
        for index in range(25):
            path = self.base / f"legacy_{index:02d}"
            path.mkdir()
            (path / "artifact.txt").write_text("x", encoding="utf-8")
            legacy_dirs.append(path)
        created = self.make_case("ip", "8.8.8.8")
        self.db.add_entity(created.name, "ip", "8.8.8.8", "src")
        self.db.add_run(
            created.name, "ip", "8.8.8.8", status="ok",
            started_at="x", finished_at="y",
        )
        # Extra files at the base dir: HTML/JSON/CSV/MD artifacts are removed, other files kept.
        for name in ("old.html", "old.json", "old.csv", "old.md"):
            (self.base / name).write_text("x", encoding="utf-8")
        keep = self.base / "keep.bin"
        keep.write_text("keep", encoding="utf-8")
        db_path = Path(self.db.path)
        self.assertTrue(db_path.exists())

        removed = self.mgr.wipe_all()

        self.assertEqual(removed, 26)  # 25 legacy dirs + 1 created case
        self.assertTrue(all(not path.exists() for path in legacy_dirs))
        self.assertFalse(created.path.exists())
        for name in ("old.html", "old.json", "old.csv", "old.md"):
            self.assertFalse((self.base / name).exists())
        self.assertTrue(keep.exists())
        self.assertTrue(db_path.exists())
        stats = self.db.stats()
        self.assertEqual(stats["counts"], {"cases": 0, "entities": 0, "runs": 0})
        remaining_dirs = [p.name for p in self.base.iterdir() if p.is_dir()]
        self.assertEqual(remaining_dirs, [])

    def test_wipe_all_does_not_follow_or_delete_symlink_targets(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "precious.txt").write_text("do not touch", encoding="utf-8")
        link_dir = self.base / "linked_case"
        link_file = self.base / "linked.html"
        try:
            link_dir.symlink_to(outside, target_is_directory=True)
            link_file.symlink_to(outside / "precious.txt")
        except OSError as exc:  # pragma: no cover
            self.skipTest(f"symlinks unavailable: {exc}")
        real_case = self.make_case("mod", "target")
        removed = self.mgr.wipe_all()
        self.assertEqual(removed, 1)  # only the real case directory
        self.assertTrue((outside / "precious.txt").exists())
        self.assertEqual((outside / "precious.txt").read_text(encoding="utf-8"), "do not touch")
        self.assertTrue(link_dir.is_symlink())
        self.assertTrue(link_file.is_symlink())
        self.assertFalse(real_case.path.exists())

    def test_delete_never_follows_symlink_escaping_base(self):
        outside = self.tmp / "outside_dir"
        outside.mkdir()
        (outside / "precious.txt").write_text("do not touch", encoding="utf-8")
        link = self.base / "evil_link"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError as exc:  # pragma: no cover
            self.skipTest(f"symlinks unavailable: {exc}")
        # safe_join resolves the symlink outside base, so the name is refused outright.
        self.assertFalse(self.mgr.delete("evil_link"))
        self.assertTrue((outside / "precious.txt").exists())
        self.assertTrue(link.is_symlink())


if __name__ == "__main__":
    unittest.main()
