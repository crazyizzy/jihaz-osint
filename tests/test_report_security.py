"""Security regression tests for jihaz.report: HTML/MD/CSV/STIX/graph escaping."""
from __future__ import annotations

import csv
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz import report, util
from jihaz.case import Case
from jihaz.modules.base import ModuleResult

XSS = "<script>alert(1)</script>"
ATTR_BREAK = '" onerror=alert(2) x="'
CLOSE_TAG = "</script><img src=x onerror=alert(3)>"
CSV_FORMULA = "=cmd|' /C calc'!A0"
MARKDOWN_INJECTION = "# [click](javascript:alert(4)) | `code`"
PAYLOADS = (XSS, ATTR_BREAK, CLOSE_TAG, CSV_FORMULA)
UUID_RE = re.compile(r"^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def make_fixtures():
    case = {
        "name": XSS,
        "module": CLOSE_TAG,
        "target": ATTR_BREAK,
        "authorized": True,
        "scope_note": CSV_FORMULA,
        "created_at": "2024-01-01T00:00:00+00:00",
        "status": "ok",
        "path": "/tmp/ignored",
    }
    result = ModuleResult(
        key="fake",
        title=XSS,
        target=ATTR_BREAK,
        status="partial",
        risk="high",
        sections={"SECTION <b>": [CSV_FORMULA, CLOSE_TAG, XSS, MARKDOWN_INJECTION]},
        errors=[XSS],
    )
    result.add_finding("other", CLOSE_TAG, ATTR_BREAK, confidence="high", detail=CSV_FORMULA)
    result.add_finding("ip", "8.8.8.8", "fixture source", confidence="high", detail="normal")
    entities = [
        {
            "id": 1,
            "case_name": XSS,
            "ts": "2024-01-01T00:00:00Z",
            "etype": "other",
            "val": CLOSE_TAG,
            "src": ATTR_BREAK,
            "confidence": "high",
            "detail": CSV_FORMULA,
        },
        {
            "id": 2,
            "case_name": XSS,
            "ts": "2024-01-01T00:00:00Z",
            "etype": "ip",
            "val": "8.8.8.8",
            "src": "fixture source",
            "confidence": "high",
            "detail": "normal",
        },
    ]
    runs = [
        {
            "id": 1,
            "module": "fake",
            "target": ATTR_BREAK,
            "status": "partial",
            "started_at": "2024-01-01T00:00:00Z",
            "finished_at": "2024-01-01T00:00:01Z",
            "error": XSS,
            "result_json": "",
        }
    ]
    ai_brief = {"text": XSS + "\n" + CLOSE_TAG + "\n" + CSV_FORMULA, "model": ATTR_BREAK, "ok": True}
    return case, [result], entities, runs, ai_brief


class DossierHtmlSecurityTests(unittest.TestCase):
    def test_all_untrusted_values_are_escaped(self):
        case, results, entities, runs, ai_brief = make_fixtures()
        html = report.render_dossier_html(
            case, results, entities, runs, ai_brief=ai_brief, ai_model=ATTR_BREAK
        )
        self.assertIsInstance(html, str)
        for payload in PAYLOADS:
            with self.subTest(payload=payload):
                self.assertIn(util.html_escape(payload), html)
                self.assertNotIn(payload, html)
        # Markdown-only syntax is plain text in HTML (it contains no HTML metacharacters).
        self.assertIn(util.html_escape(MARKDOWN_INJECTION), html)
        lowered = html.lower()
        # No raw attacker-controlled tags or event handlers can survive.
        for token in ("<script", "<img", "<iframe", "<svg", "<object", "<embed"):
            with self.subTest(token=token):
                self.assertNotIn(token, lowered)
        # The dossier itself does not embed executable script at all.
        self.assertNotIn("<script", lowered)
        self.assertNotIn("innerHTML", html)
        # The escaped case name is present in the title.
        self.assertIn(f"<title>JIHĀZ Dossier — {util.html_escape(XSS)}</title>", html)
        # AI text is escaped too, and labelled model-generated.
        self.assertIn(util.html_escape(CLOSE_TAG), html)
        self.assertIn("AI", html)

    def test_malicious_entity_source_and_detail_escaped(self):
        case = {"name": "safe_case", "path": "/tmp/ignored"}
        entities = [{
            "etype": "ip", "val": "8.8.8.8",
            "src": ATTR_BREAK + " onmouseover=alert(1)",
            "detail": CLOSE_TAG,
        }]
        html = report.render_dossier_html(case, [], entities)
        self.assertNotIn(ATTR_BREAK, html)
        self.assertNotIn(CLOSE_TAG, html)
        self.assertNotIn("<img", html.lower())
        self.assertIn(util.html_escape(CLOSE_TAG), html)
        self.assertIn(util.html_escape(ATTR_BREAK + " onmouseover=alert(1)"), html)

    def test_markdown_is_escaped(self):
        case, results, entities, runs, ai_brief = make_fixtures()
        md = report.render_markdown(case, results, entities, runs, ai_brief=ai_brief)
        for payload in PAYLOADS + (MARKDOWN_INJECTION,):
            with self.subTest(payload=payload):
                self.assertNotIn(payload, md)
        self.assertNotIn("<script", md.lower())
        self.assertIn("&lt;script&gt;alert\\(1\\)&lt;/script&gt;", md)
        self.assertIn("\\|", md)  # table delimiters inside cells are escaped
        # Closing-tag payload is escaped as HTML entities.
        self.assertIn("&lt;/script&gt;&lt;img src=x onerror=alert\\(3\\)&gt;", md)

    def test_write_dossier_uses_case_write_text_and_rejects_unsafe_dict_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "safe_case"
            case_dir.mkdir()
            _fixture_case, results, entities, runs, _ai_brief = make_fixtures()
            case = Case(name="safe_case", path=case_dir, module="fake", target="x")
            written = report.write_dossier(case, results, entities, runs)
            self.assertEqual(Path(written), case_dir / "DOSSIER.html")
            html = Path(written).read_text(encoding="utf-8")
            self.assertNotIn(XSS, html)
            self.assertIn(util.html_escape(XSS), html)
            # A dictionary case name that escapes base_dir must be rejected.
            with self.assertRaises(util.PathSafetyError):
                report.write_dossier({"base_dir": tmp, "name": "../escape"}, [], [])
            self.assertFalse((Path(tmp).parent / "escape" / "DOSSIER.html").exists())


class GraphSecurityTests(unittest.TestCase):
    def test_graph_cannot_be_broken_out_of_script_by_labels_or_case_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            entities = [{
                "id": 1,
                "case_name": XSS,
                "ts": "2024-01-01T00:00:00Z",
                "etype": "other",
                "val": CLOSE_TAG,
                "src": ATTR_BREAK,
                "confidence": "high",
                "detail": CSV_FORMULA,
            }]
            path = report.write_graph(tmp, entities, cases=[{"name": XSS}])
            self.assertEqual(Path(path), Path(tmp) / "GRAPH.html")
            html = Path(path).read_text(encoding="utf-8")
            # The raw payload must never appear; json_for_script escapes <, > and &.
            self.assertNotIn(CLOSE_TAG, html)
            self.assertNotIn(XSS, html)
            self.assertNotIn("<img", html.lower())
            self.assertIn("\\u003c/script\\u003e", html)
            self.assertIn("\\u003cscript\\u003e", html)
            # Only the template's own single script block exists.
            self.assertEqual(html.count("<script>"), 1)
            self.assertEqual(html.count("</script>"), 1)
            self.assertNotIn("innerHTML", html)
            match = re.search(r"const DATA = (.*?);\n", html, re.S)
            self.assertIsNotNone(match)
            data = json.loads(match.group(1))
            self.assertIn("nodes", data)
            serialized = json.dumps(data)
            # The dangerous values remain intact in the JSON data (encoded as \u escapes)
            # and are rendered only through canvas text / textContent.
            self.assertIn("</script><img src=x onerror=alert(3)>", serialized)
            self.assertTrue(any(node.get("kind") == "case" for node in data["nodes"]))
            labels = " ".join(str(node.get("label", "")) for node in data["nodes"]).lower()
            self.assertIn("<script>alert(1)</script>", labels)

    def test_graph_caps_nodes_and_dedupes(self):
        with tempfile.TemporaryDirectory() as tmp:
            entities = [
                {"id": i, "case_name": "case", "etype": "ip", "val": f"10.0.{i // 250}.{i % 250}", "src": "s"}
                for i in range(750)
            ]
            data_path = report.write_graph(tmp, entities)
            html = Path(data_path).read_text(encoding="utf-8")
            match = re.search(r"const DATA = (.*?);\n", html, re.S)
            data = json.loads(match.group(1))
            self.assertLessEqual(data["shown_entities"], report._GRAPH_NODE_CAP)
            self.assertTrue(data["truncated"])
            self.assertEqual(len(data["nodes"]), len({node["id"] for node in data["nodes"]}))


class ExportSecurityTests(unittest.TestCase):
    def test_export_case_json_markdown_csv_and_stix(self):
        case, results, entities, runs, _ai = make_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            written = report.export_case(case, entities, runs, tmp)
            self.assertEqual(set(written), {"json", "md", "csv", "stix"})
            for path in written.values():
                self.assertTrue(Path(path).is_file(), path)
                self.assertEqual(Path(path).parent, Path(tmp))

            # JSON bundle is valid JSON and preserves data.
            data = json.loads(Path(written["json"]).read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], "jihaz.case.export.v2")
            self.assertEqual(data["case"]["name"], XSS)
            self.assertEqual(len(data["entities"]), 2)
            self.assertEqual(len(data["runs"]), 1)
            self.assertEqual(data["metadata"]["entity_count"], 2)

            # Markdown exists and contains no raw injection.
            md = Path(written["md"]).read_text(encoding="utf-8")
            self.assertNotIn(XSS, md)
            self.assertIn("&lt;script&gt;", md)

            # CSV parses with the stdlib reader and neutralizes formula cells.
            csv_text = Path(written["csv"]).read_text(encoding="utf-8")
            rows = list(csv.reader(io.StringIO(csv_text)))
            self.assertEqual(
                rows[0],
                ["case_name", "ts", "etype", "val", "src", "confidence", "detail"],
            )
            self.assertEqual(len(rows), 3)
            for row in rows:
                self.assertEqual(len(row), 7)
                for cell in row:
                    self.assertNotIn(cell[:1], {"=", "+", "-", "\t", "\r"})
                    self.assertFalse(cell.startswith("@"))
            data_row = rows[1]
            self.assertEqual(data_row[0], XSS)
            self.assertEqual(data_row[3], CLOSE_TAG)
            self.assertEqual(data_row[4], ATTR_BREAK)
            self.assertEqual(data_row[6], "'" + CSV_FORMULA)  # formula neutralized with a prefix
            self.assertNotEqual(data_row[6], CSV_FORMULA)

            # STIX bundle has valid ids and a bundle root.
            stix = json.loads(Path(written["stix"]).read_text(encoding="utf-8"))
            self.assertEqual(stix["type"], "bundle")
            self.assertTrue(stix["id"].startswith("bundle--"))
            self.assertTrue(UUID_RE.match(stix["id"]), stix["id"])
            ids = [obj["id"] for obj in stix["objects"]]
            self.assertEqual(len(ids), len(set(ids)))
            for object_id in ids:
                self.assertTrue(UUID_RE.match(object_id), object_id)
            self.assertEqual(stix["objects"][0]["type"], "identity")
            types = {obj["type"] for obj in stix["objects"]}
            self.assertIn("indicator", types)
            self.assertIn("x-jihaz-entity", types)

    def test_build_stix_bundle_maps_types_and_escapes_custom_values(self):
        case = {"name": XSS, "created_at": "2024-01-01T00:00:00Z"}
        entities = [
            {"etype": "ip", "val": "8.8.8.8", "src": "s", "case_name": XSS},
            {"etype": "domain", "val": "example.com", "src": "s", "case_name": XSS},
            {"etype": "url", "val": "https://example.com/x", "src": "s", "case_name": XSS},
            {"etype": "email", "val": "alice@example.com", "src": "s", "case_name": XSS},
            {"etype": "hash", "val": "a" * 64, "src": "s", "case_name": XSS},
            {"etype": "ip", "val": "not-an-ip' OR file:name = 'x", "src": "s", "case_name": XSS},
            {"etype": "other", "val": CLOSE_TAG, "src": ATTR_BREAK, "case_name": XSS, "detail": CSV_FORMULA},
        ]
        bundle = report.build_stix_bundle(case, entities, runs=[])
        self.assertEqual(bundle["type"], "bundle")
        self.assertTrue(UUID_RE.match(bundle["id"]))
        self.assertEqual(bundle["objects"][0]["type"], "identity")
        by_type = {}
        for obj in bundle["objects"]:
            by_type.setdefault(obj["type"], []).append(obj)
        self.assertEqual(len(by_type["indicator"]), 5)
        self.assertEqual(len(by_type["x-jihaz-entity"]), 2)
        for obj in bundle["objects"]:
            self.assertTrue(UUID_RE.match(obj["id"]))
            self.assertNotIn("' OR ", obj.get("pattern", ""))
        # The malformed IP must not become an indicator with an injected pattern.
        indicators = by_type["indicator"]
        for indicator in indicators:
            self.assertNotIn("OR", indicator["pattern"])
            self.assertTrue(indicator["pattern"].startswith("["))
        custom_values = {obj["x_jihaz_value"] for obj in by_type["x-jihaz-entity"]}
        self.assertIn(CLOSE_TAG, custom_values)
        self.assertIn("not-an-ip' OR file:name = 'x", custom_values)

    def test_export_case_unknown_format_fails_before_writing(self):
        case, _results, entities, runs, _ai = make_fixtures()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                report.export_case(case, entities, runs, tmp, formats=["json", "exe"])
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
