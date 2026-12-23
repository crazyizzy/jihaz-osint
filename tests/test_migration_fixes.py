"""Regression tests for legacy DB migration and analysis weighting fixes."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401
from jihaz.analysis import analyze_evidence
from jihaz.db import IntelDB


class LegacyMigrationTests(unittest.TestCase):
    def test_legacy_entities_table_migrates_and_persists(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "intel.db"
            conn = sqlite3.connect(path)
            conn.execute(
                "CREATE TABLE entities (id INTEGER PRIMARY KEY, ts TEXT, case_name TEXT, "
                "etype TEXT, val TEXT, src TEXT)"
            )
            conn.execute(
                "INSERT INTO entities(ts, case_name, etype, val, src) VALUES ('t','c','note','old','s')"
            )
            conn.commit()
            conn.close()

            db = IntelDB(path)
            columns = {row[1] for row in db._connect().execute("PRAGMA table_info(entities)")}
            self.assertTrue({"confidence", "detail"} <= columns)
            self.assertTrue(db.add_entity("c", "note", "new", "s"))
            self.assertFalse(db.add_entity("c", "note", "new", "s"))
            self.assertTrue(db.query_entities("new"))
            db.add_entities  # attribute exists


class AnalysisWeightingTests(unittest.TestCase):
    def test_dorks_echo_and_org_pollution(self):
        entities = [
            {"etype": "org", "val": "Proton AG", "src": "RDAP", "confidence": "high"},
            {"etype": "username", "val": "mtor1c", "src": "Dorks generator", "confidence": "high"},
        ]
        out = analyze_evidence(entities, [], seeds=["mtor1c"])
        source_mix = "\n".join(out["sections"]["SOURCE MIX"])
        self.assertIn("Dorks generator", source_mix)
        self.assertIn("target echo", source_mix)
        identity = "\n".join(out["sections"]["IDENTITY CANDIDATES"])
        self.assertNotIn("Proton AG", identity)
        summary = "\n".join(out["sections"]["EVIDENCE SUMMARY"])
        self.assertIn("Organisation/infrastructure entities", summary)
        self.assertIn("Proton AG", summary)


if __name__ == "__main__":
    unittest.main()
