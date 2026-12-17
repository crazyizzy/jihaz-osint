"""Tests for jihaz.db.IntelDB: entities, dedupe, search, runs, ordering, wipe."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401  (sets sys.path)
from jihaz.db import IntelDB
from jihaz.modules.base import Finding


class DBTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "intel.db"
        self.db = IntelDB(self.path)


class EntityTests(DBTestCase):
    def test_add_entity_and_dedupe(self):
        self.assertTrue(self.db.add_entity("case1", "ip", "8.8.8.8", "sourceA"))
        # Same case/type/value/source is deduplicated.
        self.assertFalse(self.db.add_entity("case1", "ip", "8.8.8.8", "sourceA"))
        # Different source, type or case is a distinct row.
        self.assertTrue(self.db.add_entity("case1", "ip", "8.8.8.8", "sourceB"))
        self.assertTrue(self.db.add_entity("case1", "host", "8.8.8.8", "sourceA"))
        self.assertTrue(self.db.add_entity("case2", "ip", "8.8.8.8", "sourceA"))
        self.assertEqual(len(self.db.entities_for_case("case1")), 3)
        self.assertEqual(len(self.db.entities_for_case("case2")), 1)

    def test_add_entity_rejects_blank_values(self):
        self.assertFalse(self.db.add_entity("case1", "ip", "", "src"))
        self.assertFalse(self.db.add_entity("case1", "ip", None, "src"))
        self.assertFalse(self.db.add_entity("case1", "ip", "None", "src"))
        self.assertEqual(self.db.entities_for_case("case1"), [])

    def test_add_entity_metadata_and_auto_case(self):
        finding = Finding("ip", "1.1.1.1", "src", confidence="high", detail="detail")
        self.assertTrue(self.db.add_entity("case1", "ip", "1.1.1.1", "src", confidence="high", detail="detail"))
        rows = self.db.entities_for_case("case1")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        for key in ("id", "case_name", "ts", "etype", "val", "src", "confidence", "detail"):
            self.assertIn(key, row)
        self.assertEqual(row["case_name"], "case1")
        self.assertEqual(row["etype"], "ip")
        self.assertEqual(row["val"], "1.1.1.1")
        self.assertEqual(row["src"], "src")
        self.assertEqual(row["confidence"], "high")
        self.assertEqual(row["detail"], "detail")
        case = self.db.get_case("case1")
        self.assertIsNotNone(case)
        self.assertEqual(case["name"], "case1")
        self.assertEqual(finding.value, "1.1.1.1")

    def test_add_entities_accepts_findings_and_dicts(self):
        findings = [
            Finding("username", "alice", "GitHub"),
            {"etype": "email", "value": "alice@example.com", "source": "Gravatar", "confidence": "high"},
            {"etype": "email", "value": "alice@example.com", "source": "Gravatar"},  # duplicate
            {"etype": "ip", "val": "should-be-ignored", "source": "x"},  # wrong dict key -> blank val
        ]
        inserted = self.db.add_entities("case1", findings)
        self.assertEqual(inserted, 2)
        values = {(row["etype"], row["val"], row["src"]) for row in self.db.entities_for_case("case1")}
        self.assertEqual(
            values,
            {("username", "alice", "GitHub"), ("email", "alice@example.com", "Gravatar")},
        )

    def test_entities_for_case_filtering_and_limit(self):
        self.db.add_entity("caseA", "ip", "8.8.8.8", "src")
        self.db.add_entity("caseA", "ip", "1.1.1.1", "src")
        self.db.add_entity("caseB", "ip", "9.9.9.9", "src")
        rows = self.db.entities_for_case("caseA")
        self.assertEqual([row["val"] for row in rows], ["8.8.8.8", "1.1.1.1"])
        self.assertEqual(len(self.db.entities_for_case("caseA", limit=1)), 1)
        self.assertEqual(self.db.entities_for_case("missing"), [])


class SearchTests(DBTestCase):
    def setUp(self):
        super().setUp()
        self.db.add_entity("caseA", "email", "alice@example.com", "Gravatar", detail="profile")
        self.db.add_entity("caseA", "username", "alice", "GitHub", detail="account")
        self.db.add_entity("caseA", "ip", "8.8.8.8", "Shodan", detail="ports")
        self.db.add_entity("caseB", "email", "bob@example.com", "HIBP", detail="breach")

    def test_query_entities_matches_value_source_and_type(self):
        for query, expected in (
            ("alice", {("email", "alice@example.com"), ("username", "alice")}),
            ("Gravatar", {("email", "alice@example.com")}),
            ("Shodan", {("ip", "8.8.8.8")}),
            ("bob@example.com", {("email", "bob@example.com")}),
            ("nomatch", set()),
        ):
            with self.subTest(query=query):
                rows = self.db.query_entities(query, limit=50)
                self.assertEqual({(row["etype"], row["val"]) for row in rows}, expected)

    def test_query_entities_case_filter(self):
        rows = self.db.query_entities("", case="caseB")
        self.assertEqual({(row["etype"], row["val"]) for row in rows}, {("email", "bob@example.com")})
        rows = self.db.query_entities("alice", case="caseB")
        self.assertEqual(rows, [])

    def test_query_entities_like_fallback(self):
        # Disable FTS to exercise the LIKE path deterministically.
        self.db._fts = False
        rows = self.db.query_entities("alice")
        self.assertEqual({(row["etype"], row["val"]) for row in rows}, {("email", "alice@example.com"), ("username", "alice")})
        rows = self.db.query_entities("Gravatar", case="caseA")
        self.assertEqual({row["val"] for row in rows}, {"alice@example.com"})
        self.assertEqual(self.db.query_entities("alice", case="caseB"), [])

    def test_query_entities_like_escapes_wildcards(self):
        self.db._fts = False
        self.db.add_entity("caseA", "note", "100% legit", "src")
        self.db.add_entity("caseA", "note", "plain_value", "src")
        # A bare wildcard query must not match every row.
        values = {row["val"] for row in self.db.query_entities("%")}
        self.assertIn("100% legit", values)
        self.assertNotIn("plain_value", values)
        values = {row["val"] for row in self.db.query_entities("_")}
        self.assertIn("plain_value", values)
        self.assertNotIn("100% legit", values)

    def test_query_entities_limit_and_empty_query(self):
        rows = self.db.query_entities("", limit=2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(self.db.query_entities("", limit=1)), 1)
        all_rows = self.db.query_entities("", limit=50)
        self.assertEqual(len(all_rows), 4)

    def test_query_entities_fts_special_characters_do_not_crash(self):
        # FTS MATCH syntax errors are caught and fall back to LIKE.
        for query in ('"', "alice AND", "email:", "a*", "foo-bar", "alice@example.com"):
            with self.subTest(query=query):
                self.assertIsInstance(self.db.query_entities(query), list)


class CaseAndRunTests(DBTestCase):
    def test_upsert_get_case_and_status(self):
        self.db.upsert_case(
            "case1", module="ip", target="8.8.8.8", authorized=True,
            scope_note="authorized by ticket #1", created_at="2024-01-01T00:00:00+00:00",
        )
        case = self.db.get_case("case1")
        self.assertEqual(case["name"], "case1")
        self.assertEqual(case["module"], "ip")
        self.assertEqual(case["target"], "8.8.8.8")
        self.assertEqual(case["authorized"], 1)
        self.assertEqual(case["scope_note"], "authorized by ticket #1")
        self.assertEqual(case["status"], "open")
        self.db.set_case_status("case1", "done")
        self.assertEqual(self.db.get_case("case1")["status"], "done")
        self.assertIsNone(self.db.get_case("missing"))

    def test_list_cases_ordered_by_created_time_not_name(self):
        # Fresh DB so no auto-created rows interfere with the explicit timestamps.
        db = IntelDB(Path(self._tmp.name) / "ordering.db")
        db.upsert_case("zzz_old", created_at="2020-01-01T00:00:00+00:00")
        db.upsert_case("aaa_new", created_at="2030-01-01T00:00:00+00:00")
        db.upsert_case("mmm_mid", created_at="2025-01-01T00:00:00+00:00")
        db.add_entity("aaa_new", "ip", "8.8.8.8", "src")
        db.add_run(
            "aaa_new", "ip", "8.8.8.8", status="ok",
            started_at="2024-01-01T00:00:00Z", finished_at="2024-01-01T00:00:01Z",
        )
        names = [row["name"] for row in db.list_cases(20)]
        self.assertEqual(names, ["aaa_new", "mmm_mid", "zzz_old"])
        self.assertEqual([row["name"] for row in db.list_cases(2)], ["aaa_new", "mmm_mid"])
        newest = db.list_cases(1)[0]
        self.assertEqual(newest["entity_count"], 1)
        self.assertEqual(newest["run_count"], 1)
        self.assertEqual(newest["name"], "aaa_new")

    def test_runs_roundtrip_and_ordering(self):
        result_json = {"key": "ip", "status": "ok", "findings": [{"value": "8.8.8.8"}]}
        first_id = self.db.add_run(
            "case1", "ip", "8.8.8.8", status="ok",
            started_at="2024-01-01T00:00:00Z", finished_at="2024-01-01T00:00:01Z",
            result_json=result_json,
        )
        second_id = self.db.add_run(
            "case1", "domain", "example.com", status="partial",
            started_at="2024-01-01T00:01:00Z", finished_at="2024-01-01T00:01:01Z",
            error="one source failed", result_json="not json",
        )
        self.assertGreater(second_id, first_id)
        self.db.add_run(
            "case2", "ip", "1.1.1.1", status="failed",
            started_at="2024-01-01T00:02:00Z", finished_at="2024-01-01T00:02:01Z", error="boom",
        )
        runs = self.db.runs_for_case("case1")
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0]["id"], second_id)  # newest first
        self.assertEqual(runs[0]["module"], "domain")
        self.assertEqual(runs[0]["status"], "partial")
        self.assertEqual(runs[0]["error"], "one source failed")
        self.assertEqual(runs[1]["module"], "ip")
        self.assertEqual(json_loads(runs[1]["result_json"]), result_json)
        self.assertEqual(len(self.db.runs_for_case("case1", limit=1)), 1)
        self.assertEqual(self.db.runs_for_case("missing"), [])

    def test_case_bundle(self):
        self.db.upsert_case("case1", module="ip", target="8.8.8.8", authorized=True)
        self.db.add_entity("case1", "ip", "8.8.8.8", "src")
        self.db.add_run(
            "case1", "ip", "8.8.8.8", status="ok",
            started_at="2024-01-01T00:00:00Z", finished_at="2024-01-01T00:00:01Z",
        )
        bundle = self.db.case_bundle("case1")
        self.assertEqual(bundle["case"]["name"], "case1")
        self.assertEqual(len(bundle["entities"]), 1)
        self.assertEqual(len(bundle["runs"]), 1)
        self.assertIn("exported_at", bundle)
        self.assertIsNone(self.db.case_bundle("missing"))

    def test_delete_case_removes_related_rows_only(self):
        self.db.upsert_case("case1")
        self.db.upsert_case("case2")
        self.db.add_entity("case1", "ip", "8.8.8.8", "src")
        self.db.add_entity("case2", "ip", "1.1.1.1", "src")
        self.db.add_run(
            "case1", "ip", "8.8.8.8", status="ok",
            started_at="x", finished_at="y",
        )
        self.db.add_run(
            "case2", "ip", "1.1.1.1", status="ok",
            started_at="x", finished_at="y",
        )
        self.db.delete_case("case1")
        self.assertIsNone(self.db.get_case("case1"))
        self.assertEqual(self.db.entities_for_case("case1"), [])
        self.assertEqual(self.db.runs_for_case("case1"), [])
        self.assertIsNotNone(self.db.get_case("case2"))
        self.assertEqual(len(self.db.entities_for_case("case2")), 1)
        self.assertEqual(len(self.db.runs_for_case("case2")), 1)

    def test_wipe_removes_everything_including_fts_rows(self):
        self.db.upsert_case("case1")
        self.db.add_entity("case1", "ip", "8.8.8.8", "src")
        self.db.add_run(
            "case1", "ip", "8.8.8.8", status="ok",
            started_at="x", finished_at="y",
        )
        self.db.wipe()
        self.assertEqual(self.db.entities_for_case("case1"), [])
        self.assertEqual(self.db.runs_for_case("case1"), [])
        self.assertIsNone(self.db.get_case("case1"))
        self.assertEqual(self.db.query_entities("8.8.8.8"), [])
        self.assertEqual(self.db.query_entities("", limit=50), [])
        stats = self.db.stats()
        self.assertEqual(stats["counts"], {"cases": 0, "entities": 0, "runs": 0})

    def test_stats(self):
        self.db.add_entity("case1", "ip", "8.8.8.8", "src")
        self.db.add_entity("case1", "ip", "1.1.1.1", "src")
        self.db.add_entity("case1", "domain", "example.com", "src")
        self.db.upsert_case("case2")
        self.db.add_run(
            "case1", "ip", "8.8.8.8", status="ok",
            started_at="x", finished_at="y",
        )
        stats = self.db.stats()
        self.assertEqual(stats["path"], str(self.path))
        self.assertEqual(stats["counts"], {"cases": 2, "entities": 3, "runs": 1})
        self.assertEqual(stats["by_type"], {"ip": 2, "domain": 1})
        self.assertIsInstance(stats["fts"], bool)
        self.assertGreater(stats["db_bytes"], 0)


def json_loads(text: str):
    import json

    return json.loads(text)


if __name__ == "__main__":
    unittest.main()
