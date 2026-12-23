"""Offline tests for the local watchlist store and runner (jihaz/watch.py)."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from support import FakeHttp, make_config

from jihaz.modules.base import Finding, ModuleResult
from jihaz.orchestrator import Orchestrator
from jihaz.scope import ScopeNotConfirmed
from jihaz.util import PathSafetyError
from jihaz.watch import (
    MAX_SEEN_VALUES,
    WatchError,
    WatchStore,
    add_watch,
    due_watches,
    format_new_findings,
    get_watch,
    list_watches,
    remove_watch,
    run_due,
    run_watch,
    summarize_watch,
    update_watch,
)

FIXED = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


class FakeOrchestrator:
    """Minimal stand-in for Orchestrator.run_module with recording and failures."""

    def __init__(self, config, outcomes=None, exc=None):
        self.config = config
        self.outcomes = list(outcomes or [])
        self.exc = exc
        self.calls = []

    def run_module(self, module_key, target, **kwargs):
        call = {"module": module_key, "target": target}
        call.update(kwargs)
        self.calls.append(call)
        if self.exc is not None:
            raise self.exc
        if not self.outcomes:
            raise AssertionError("FakeOrchestrator ran out of fake outcomes")
        return self.outcomes.pop(0)


def make_outcome(
    findings,
    *,
    status="ok",
    errors=None,
    dossier_path=None,
    case=None,
):
    """Build a minimal orchestrator outcome shaped like _persist_and_report."""
    result = ModuleResult(key="domain", title="fake", target="example.com", status=status)
    for etype, value, source in findings:
        result.findings.append(Finding(etype=etype, value=value, source=source))
    result.errors = list(errors or [])
    return {
        "case": case
        if case is not None
        else {"name": "domain-example.com", "module": "domain", "target": "example.com"},
        "result": result,
        "entities": [{"etype": f.etype, "val": f.value} for f in result.findings],
        "runs": [],
        "dossier_path": dossier_path,
        "inserted": len(result.findings),
        "brief": None,
        "ai_error": "",
        "dossier_error": "",
    }


class WatchTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.base = self.tmp / "cases"
        self.config = make_config(base_dir=self.base)
        self.interval = 60

    def add(self, target="example.com", **kwargs):
        kwargs.setdefault("interval_minutes", self.interval)
        return add_watch(self.config, "domain", target, **kwargs)

    # -- store CRUD ------------------------------------------------------------
    def test_add_list_get_remove_roundtrip(self):
        row = add_watch(
            self.config,
            "domain",
            "example.com",
            interval_minutes=60,
            options={"depth": 2, "nested": {"tags": ["a", "b"]}},
            scope_note="authorized by ticket 42",
            authorized=True,
        )
        for key in (
            "id",
            "module",
            "target",
            "interval_minutes",
            "options",
            "created_at",
            "last_run_at",
            "next_run_at",
            "last_status",
            "last_new_count",
            "seen_values",
            "baseline",
            "authorized",
            "scope_note",
            "due",
        ):
            self.assertIn(key, row)
        self.assertEqual(row["module"], "domain")
        self.assertEqual(row["target"], "example.com")
        self.assertEqual(row["interval_minutes"], 60)
        self.assertEqual(row["options"], {"depth": 2, "nested": {"tags": ["a", "b"]}})
        self.assertEqual(row["scope_note"], "authorized by ticket 42")
        self.assertTrue(row["authorized"])
        self.assertEqual(row["last_run_at"], None)
        self.assertEqual(row["next_run_at"], None)
        self.assertEqual(row["last_status"], "")
        self.assertEqual(row["last_new_count"], 0)
        self.assertEqual(row["seen_values"], [])
        self.assertEqual(row["baseline"], [])
        self.assertTrue(row["due"])
        self.assertTrue(row["created_at"].endswith("+00:00"))
        self.assertIsNotNone(datetime.fromisoformat(row["created_at"]))

        second = self.add("second.example")
        rows = list_watches(self.config)
        self.assertEqual([item["id"] for item in rows], [second["id"], row["id"]])
        self.assertTrue(all(item["due"] for item in rows))

        fetched = get_watch(self.config, row["id"])
        self.assertEqual(fetched["target"], "example.com")
        self.assertEqual(fetched["options"], row["options"])
        self.assertIsNone(get_watch(self.config, 424242))
        self.assertIsNone(get_watch(self.config, "not-an-id"))

        self.assertTrue(remove_watch(self.config, row["id"]))
        self.assertIsNone(get_watch(self.config, row["id"]))
        self.assertFalse(remove_watch(self.config, row["id"]))
        self.assertFalse(remove_watch(self.config, "not-an-id"))
        self.assertEqual([item["id"] for item in list_watches(self.config)], [second["id"]])

    def test_validation_of_module_target_options_and_interval(self):
        for bad_target in ("", "   ", None):
            with self.assertRaises(ValueError):
                add_watch(self.config, "domain", bad_target)
        for bad_module in ("", "   ", None):
            with self.assertRaises(ValueError):
                add_watch(self.config, bad_module, "example.com")
        with self.assertRaises(ValueError):
            add_watch(self.config, "no-such-module-xyz", "example.com")
        with self.assertRaises(ValueError):
            add_watch(self.config, "domain", "example.com", options=["not", "a", "mapping"])
        with self.assertRaises(ValueError):
            add_watch(self.config, "domain", "example.com", options="{not json")
        with self.assertRaises(ValueError):
            add_watch(self.config, "domain", "example.com", interval_minutes="abc")
        with self.assertRaises(ValueError):
            add_watch(self.config, "domain", "example.com", interval_minutes=True)
        self.assertEqual(list_watches(self.config), [])

    def test_interval_is_clamped_to_supported_range(self):
        low = self.add("low.example", interval_minutes=1)
        high = self.add("high.example", interval_minutes=999999)
        default = self.add("default.example", interval_minutes=1440)
        negative = self.add("negative.example", interval_minutes=-10)
        numeric_text = self.add("text.example", interval_minutes="90")
        self.assertEqual(low["interval_minutes"], 5)
        self.assertEqual(high["interval_minutes"], 43200)
        self.assertEqual(default["interval_minutes"], 1440)
        self.assertEqual(negative["interval_minutes"], 5)
        self.assertEqual(numeric_text["interval_minutes"], 90)

    def test_options_persist_across_store_instances(self):
        store = WatchStore(self.config)
        self.assertEqual(store.path, Path(self.config.db_path))
        row = store.add_watch(
            "domain",
            "persist.example",
            options={"x": [1, {"y": "z"}], "flag": True},
        )
        fresh = WatchStore(self.config)
        fetched = fresh.get_watch(row["id"])
        self.assertEqual(fetched["options"], {"x": [1, {"y": "z"}], "flag": True})
        self.assertEqual(fresh.list_watches()[0]["id"], row["id"])
        self.assertEqual(get_watch(self.config, row["id"])["options"], fetched["options"])

    def test_update_watch_fields_and_validation(self):
        row = self.add("update.example", options={"a": 1}, scope_note="old")
        updated = update_watch(
            self.config,
            row["id"],
            target="updated.example",
            interval_minutes=1,
            options={"b": 2},
            scope_note="new note",
            authorized=True,
        )
        self.assertEqual(updated["target"], "updated.example")
        self.assertEqual(updated["interval_minutes"], 5)
        self.assertEqual(updated["options"], {"b": 2})
        self.assertEqual(updated["scope_note"], "new note")
        self.assertTrue(updated["authorized"])
        self.assertEqual(get_watch(self.config, row["id"])["target"], "updated.example")

        self.assertEqual(update_watch(self.config, row["id"])["target"], "updated.example")
        self.assertIsNone(update_watch(self.config, 987654, target="x.example"))
        self.assertIsNone(update_watch(self.config, "nope", target="x.example"))
        with self.assertRaises(ValueError):
            update_watch(self.config, row["id"], module="no-such-module-xyz")
        with self.assertRaises(ValueError):
            update_watch(self.config, row["id"], target="   ")
        with self.assertRaises(ValueError):
            update_watch(self.config, row["id"], next_run_at="not-a-date")

        scheduled = update_watch(self.config, row["id"], next_run_at=FIXED + timedelta(hours=2))
        self.assertEqual(scheduled["next_run_at"], "2030-01-01T14:00:00+00:00")

        store = WatchStore(self.config)
        store.record_run(
            row["id"],
            status="ok",
            new_count=1,
            seen_values=["ip:8.8.8.8"],
            baseline=["ip:8.8.8.8"],
            now=FIXED,
        )
        reset = update_watch(self.config, row["id"], reset_seen=True)
        self.assertEqual(reset["seen_values"], [])
        self.assertEqual(reset["baseline"], [])

    # -- due detection ---------------------------------------------------------
    def test_due_detection_with_fake_now(self):
        never = self.add("never.example")
        past = self.add("past.example")
        future = self.add("future.example")
        update_watch(self.config, past["id"], next_run_at="2029-12-31T00:00:00+00:00")
        update_watch(self.config, future["id"], next_run_at="2030-01-02T00:00:00+00:00")

        due_ids = {item["id"] for item in due_watches(self.config, now=FIXED)}
        self.assertEqual(due_ids, {never["id"], past["id"]})
        self.assertTrue(all(item["due"] for item in due_watches(self.config, now=FIXED)))
        self.assertEqual(
            [item["id"] for item in due_watches(self.config, now=FIXED)],
            [never["id"], past["id"]],
        )

        before = datetime(2030, 1, 2, 0, 0, 0, tzinfo=timezone.utc) - timedelta(seconds=1)
        self.assertEqual(
            [item["id"] for item in due_watches(self.config, now=before)],
            [never["id"], past["id"]],
        )
        at_future = datetime(2030, 1, 2, 0, 0, 0, tzinfo=timezone.utc)
        self.assertIn(future["id"], {item["id"] for item in due_watches(self.config, now=at_future)})
        self.assertIn(
            future["id"],
            {item["id"] for item in due_watches(self.config, now="2030-01-02T00:00:00Z")},
        )
        self.assertIn(
            future["id"],
            {item["id"] for item in due_watches(self.config, now="2030-01-02T00:00:00")},
        )
        self.assertNotIn(
            future["id"],
            {item["id"] for item in due_watches(self.config, now="2030-01-01T23:59:59+00:00")},
        )
        with self.assertRaises(ValueError):
            due_watches(self.config, now="garbage")

    # -- run_watch -------------------------------------------------------------
    def test_run_watch_diffs_new_findings_and_passes_options(self):
        row = self.add("example.com", options={"mode": "quick"})
        same_later = make_outcome(
            [("IP", "8.8.8.8", "s2"), ("domain", "Example.ORG", "s3")],
            dossier_path="/fake/cases/2/DOSSIER.html",
        )
        extra = make_outcome(
            [
                ("ip", "8.8.8.8", "s4"),
                ("ip", "9.9.9.9", "s4"),
                ("username", "neo", "s4"),
            ],
            dossier_path="/fake/cases/3/DOSSIER.html",
        )
        orch = FakeOrchestrator(
            self.config,
            outcomes=[
                make_outcome(
                    [("ip", "8.8.8.8", "s1"), ("domain", "example.org", "s1")],
                    dossier_path="/fake/cases/1/DOSSIER.html",
                ),
                same_later,
                extra,
            ],
        )

        first = run_watch(
            orch,
            row,
            authorized=True,
            write_report=False,
            ai=True,
            now=FIXED,
        )
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["total_findings"], 2)
        self.assertEqual([item["key"] for item in first["new_findings"]], ["ip:8.8.8.8", "domain:example.org"])
        self.assertEqual(first["inserted"], 2)
        self.assertEqual(first["dossier_path"], "/fake/cases/1/DOSSIER.html")
        self.assertEqual(first["error"], "")
        self.assertEqual(first["case"]["name"], "domain-example.com")

        call = orch.calls[0]
        self.assertEqual(call["module"], "domain")
        self.assertEqual(call["target"], "example.com")
        self.assertEqual(call["options"], {"mode": "quick"})
        self.assertIs(call["authorized"], True)
        self.assertIs(call["assume_yes"], True)
        self.assertEqual(call["interaction"], "json")
        self.assertIs(call["ai"], True)
        self.assertIs(call["write_report"], False)

        watch = first["watch"]
        self.assertEqual(watch["last_run_at"], "2030-01-01T12:00:00+00:00")
        self.assertEqual(watch["next_run_at"], "2030-01-01T13:00:00+00:00")
        self.assertEqual(watch["last_status"], "ok")
        self.assertEqual(watch["last_new_count"], 2)
        self.assertFalse(watch["due"])
        self.assertEqual(watch["seen_values"], ["ip:8.8.8.8", "domain:example.org"])
        self.assertEqual(watch["baseline"], ["ip:8.8.8.8", "domain:example.org"])
        self.assertEqual(watch["last_error"], "")
        persisted = get_watch(self.config, row["id"])
        self.assertEqual(persisted["seen_values"], watch["seen_values"])
        self.assertEqual(persisted["next_run_at"], watch["next_run_at"])
        json.dumps(first)

        second = run_watch(
            orch,
            first["watch"],
            authorized=True,
            write_report=False,
            now=FIXED + timedelta(minutes=1),
        )
        self.assertEqual(second["new_findings"], [])
        self.assertEqual(second["total_findings"], 2)
        self.assertEqual(second["watch"]["last_new_count"], 0)
        self.assertEqual(second["watch"]["seen_values"], watch["seen_values"])
        self.assertEqual(second["watch"]["baseline"], watch["baseline"])
        self.assertEqual(second["watch"]["last_run_at"], "2030-01-01T12:01:00+00:00")
        self.assertEqual(second["watch"]["next_run_at"], "2030-01-01T13:01:00+00:00")

        third = run_watch(
            orch,
            second["watch"],
            authorized=True,
            write_report=False,
            now=FIXED + timedelta(minutes=2),
        )
        self.assertEqual([item["key"] for item in third["new_findings"]], ["ip:9.9.9.9", "username:neo"])
        self.assertEqual(third["total_findings"], 3)
        self.assertEqual(third["watch"]["last_new_count"], 2)
        self.assertEqual(
            third["watch"]["seen_values"],
            ["ip:8.8.8.8", "domain:example.org", "ip:9.9.9.9", "username:neo"],
        )
        self.assertEqual(third["watch"]["baseline"], ["ip:8.8.8.8", "domain:example.org"])

    def test_run_watch_failed_result_is_recorded(self):
        row = self.add("failed.example")
        orch = FakeOrchestrator(
            self.config,
            outcomes=[
                make_outcome(
                    [("ip", "1.2.3.4", "s1")],
                    status="failed",
                    errors=["boom"],
                    dossier_path=None,
                )
            ],
        )
        result = run_watch(orch, row, authorized=True, write_report=True, now=FIXED)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"], "boom")
        self.assertIsNone(result["dossier_path"])
        self.assertEqual([item["key"] for item in result["new_findings"]], ["ip:1.2.3.4"])
        watch = result["watch"]
        self.assertEqual(watch["last_status"], "failed")
        self.assertEqual(watch["last_run_at"], "2030-01-01T12:00:00+00:00")
        self.assertEqual(watch["next_run_at"], "2030-01-01T13:00:00+00:00")
        self.assertEqual(watch["last_new_count"], 1)
        self.assertEqual(watch["last_error"], "boom")
        self.assertEqual(watch["seen_values"], ["ip:1.2.3.4"])
        persisted = get_watch(self.config, row["id"])
        self.assertEqual(persisted["last_status"], "failed")
        self.assertEqual(persisted["last_run_at"], "2030-01-01T12:00:00+00:00")
        self.assertEqual(persisted["last_error"], "boom")
        json.dumps(result)

    def test_run_watch_failed_without_errors_gets_fallback_message(self):
        row = self.add("failed-silent.example")
        orch = FakeOrchestrator(self.config, outcomes=[make_outcome([], status="failed")])
        result = run_watch(orch, row, authorized=True, now=FIXED)
        self.assertEqual(result["status"], "failed")
        self.assertIn("module reported status 'failed'", result["error"])
        self.assertEqual(result["watch"]["last_status"], "failed")

    def test_run_watch_unexpected_exception_is_recorded(self):
        row = self.add("boom.example")
        orch = FakeOrchestrator(self.config, exc=RuntimeError("connection lost"))
        result = run_watch(orch, row, authorized=True, now=FIXED)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"], "RuntimeError: connection lost")
        self.assertEqual(result["new_findings"], [])
        self.assertEqual(result["total_findings"], 0)
        self.assertIsNone(result["run"])
        self.assertIsNone(result["outcome"])
        watch = result["watch"]
        self.assertEqual(watch["last_status"], "error")
        self.assertEqual(watch["last_run_at"], "2030-01-01T12:00:00+00:00")
        self.assertEqual(watch["next_run_at"], "2030-01-01T13:00:00+00:00")
        self.assertEqual(watch["seen_values"], [])
        self.assertFalse(watch["due"])
        persisted = get_watch(self.config, row["id"])
        self.assertEqual(persisted["last_status"], "error")
        self.assertEqual(persisted["last_run_at"], "2030-01-01T12:00:00+00:00")
        self.assertEqual(persisted["last_error"], "RuntimeError: connection lost")
        json.dumps(result)

    def test_run_watch_scope_and_path_errors_propagate_untouched(self):
        for exc in (
            ScopeNotConfirmed("authorization not confirmed"),
            PathSafetyError("unsafe path"),
        ):
            with self.subTest(exc=type(exc).__name__):
                target = f"{type(exc).__name__.lower()}.example"
                row = self.add(target)
                orch = FakeOrchestrator(self.config, exc=exc)
                with self.assertRaises(type(exc)):
                    run_watch(orch, row, authorized=False, now=FIXED)
                persisted = get_watch(self.config, row["id"])
                self.assertIsNone(persisted["last_run_at"])
                self.assertIsNone(persisted["next_run_at"])
                self.assertEqual(persisted["seen_values"], [])
                self.assertEqual(persisted["last_status"], "")

    def test_run_watch_without_orchestrator_config_diffs_in_memory(self):
        row = self.add("no-config.example")
        orch = FakeOrchestrator(
            None,
            outcomes=[
                make_outcome([("ip", "7.7.7.7", "s1")]),
                make_outcome([("ip", "7.7.7.7", "s1")]),
            ],
        )
        first = run_watch(orch, row, authorized=True, now=FIXED)
        self.assertEqual([item["key"] for item in first["new_findings"]], ["ip:7.7.7.7"])
        self.assertEqual(first["watch"]["seen_values"], ["ip:7.7.7.7"])
        second = run_watch(
            orch,
            first["watch"],
            authorized=True,
            now=FIXED + timedelta(minutes=1),
        )
        self.assertEqual(second["new_findings"], [])
        self.assertEqual(second["watch"]["seen_values"], ["ip:7.7.7.7"])
        self.assertIsNone(get_watch(self.config, row["id"])["last_run_at"])
        json.dumps(first)

    def test_scope_confirmation_required_propagates_with_real_orchestrator(self):
        row = self.add("scope.example")
        orch = Orchestrator(self.config, http=FakeHttp())
        self.addCleanup(orch.close)
        with self.assertRaises(ScopeNotConfirmed):
            run_watch(orch, row, authorized=False, now=FIXED)
        persisted = get_watch(self.config, row["id"])
        self.assertIsNone(persisted["last_run_at"])
        self.assertIsNone(persisted["next_run_at"])
        self.assertEqual(persisted["seen_values"], [])

    def test_seen_values_are_capped_and_overflow_is_re_reported(self):
        row = self.add("cap.example")
        count = MAX_SEEN_VALUES + 25
        finding_specs = [
            ("ip", f"10.{index // 65536}.{(index // 256) % 256}.{index % 256}", "s1")
            for index in range(count)
        ]
        orch = FakeOrchestrator(
            self.config,
            outcomes=[
                make_outcome(finding_specs, dossier_path="/fake/DOSSIER.html"),
                make_outcome(finding_specs, dossier_path="/fake/DOSSIER.html"),
            ],
        )
        first = run_watch(orch, row, authorized=True, write_report=False, now=FIXED)
        self.assertEqual(len(first["new_findings"]), count)
        self.assertEqual(first["total_findings"], count)
        self.assertEqual(len(first["watch"]["seen_values"]), MAX_SEEN_VALUES)
        self.assertEqual(first["watch"]["last_new_count"], count)
        self.assertEqual(len(first["watch"]["baseline"]), count)

        second = run_watch(
            orch,
            first["watch"],
            authorized=True,
            write_report=False,
            now=FIXED + timedelta(minutes=1),
        )
        self.assertEqual(len(second["new_findings"]), count - MAX_SEEN_VALUES)
        self.assertEqual(len(second["watch"]["seen_values"]), MAX_SEEN_VALUES)
        self.assertEqual(second["watch"]["last_new_count"], count - MAX_SEEN_VALUES)
        json.dumps(first)
        json.dumps(second)

    # -- run_due ---------------------------------------------------------------
    def test_run_due_selects_only_due_watches(self):
        never = self.add("null.example")
        past = self.add("past.example")
        future = self.add("future.example")
        update_watch(self.config, past["id"], next_run_at="2029-12-31T00:00:00+00:00")
        update_watch(self.config, future["id"], next_run_at="2030-01-02T00:00:00+00:00")
        orch = FakeOrchestrator(
            self.config,
            outcomes=[
                make_outcome([("ip", "1.1.1.1", "s1")]),
                make_outcome([("ip", "2.2.2.2", "s2")]),
            ],
        )
        results = run_due(self.config, orch, authorized=True, write_report=False, now=FIXED)
        self.assertEqual([item["watch"]["id"] for item in results], [never["id"], past["id"]])
        self.assertEqual([call["target"] for call in orch.calls], ["null.example", "past.example"])
        for result in results:
            self.assertEqual(result["watch"]["last_run_at"], "2030-01-01T12:00:00+00:00")
            self.assertEqual(result["watch"]["next_run_at"], "2030-01-01T13:00:00+00:00")
        untouched = get_watch(self.config, future["id"])
        self.assertIsNone(untouched["last_run_at"])
        self.assertEqual(untouched["next_run_at"], "2030-01-02T00:00:00+00:00")
        json.dumps(results)

        self.assertEqual(run_due(self.config, orch, authorized=True, now=FIXED), [])
        self.assertEqual(len(orch.calls), 2)

    # -- robustness ------------------------------------------------------------
    def test_missing_database_is_handled_and_reads_do_not_create_it(self):
        config = make_config(base_dir=self.tmp / "missing-cases")
        db_path = Path(config.db_path)
        self.assertFalse(db_path.exists())
        self.assertEqual(list_watches(config), [])
        self.assertEqual(due_watches(config), [])
        self.assertIsNone(get_watch(config, 1))
        self.assertFalse(remove_watch(config, 1))
        self.assertFalse(db_path.exists())

        row = add_watch(config, "domain", "new.example")
        self.assertTrue(db_path.is_file())
        self.assertEqual(get_watch(config, row["id"])["target"], "new.example")

    def test_corrupt_database_is_handled_gracefully(self):
        bad_path = self.tmp / "corrupt.db"
        bad_path.write_bytes(b"this is not a sqlite database" * 64)
        config = make_config(base_dir=self.tmp / "corrupt-cases", db_path=bad_path)
        self.assertEqual(list_watches(config), [])
        self.assertEqual(due_watches(config), [])
        self.assertIsNone(get_watch(config, 1))
        self.assertFalse(remove_watch(config, 1))
        with self.assertRaises(WatchError):
            add_watch(config, "domain", "example.com")

    def test_legacy_watches_table_is_migrated(self):
        db_path = Path(self.config.db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                """CREATE TABLE watches(
                       id INTEGER PRIMARY KEY AUTOINCREMENT,
                       module TEXT, target TEXT, interval_minutes INTEGER,
                       options_json TEXT, created_at TEXT)"""
            )
            conn.execute(
                "INSERT INTO watches(module, target, interval_minutes, options_json, created_at) "
                "VALUES (?,?,?,?,?)",
                ("domain", "legacy.example", 30, '{"legacy": true}', "2029-01-01T00:00:00+00:00"),
            )
            conn.commit()
        finally:
            conn.close()

        rows = list_watches(self.config, now="2030-01-01T00:00:00+00:00")
        self.assertEqual(len(rows), 1)
        legacy = rows[0]
        self.assertEqual(legacy["target"], "legacy.example")
        self.assertEqual(legacy["interval_minutes"], 30)
        self.assertEqual(legacy["options"], {"legacy": True})
        self.assertEqual(legacy["seen_values"], [])
        self.assertEqual(legacy["baseline"], [])
        self.assertEqual(legacy["last_status"], "")
        self.assertEqual(legacy["last_new_count"], 0)
        self.assertEqual(legacy["last_error"], "")
        self.assertEqual(legacy["scope_note"], "")
        self.assertFalse(legacy["authorized"])
        self.assertIsNone(legacy["last_run_at"])
        self.assertIsNone(legacy["next_run_at"])
        self.assertTrue(legacy["due"])

        added = self.add("after-migration.example")
        self.assertEqual(len(list_watches(self.config)), 2)
        self.assertNotEqual(added["id"], legacy["id"])

        orch = FakeOrchestrator(self.config, outcomes=[make_outcome([("ip", "3.3.3.3", "s1")])])
        result = run_watch(orch, legacy, authorized=True, now="2030-01-01T00:00:00+00:00")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["watch"]["last_status"], "ok")
        self.assertEqual(result["watch"]["seen_values"], ["ip:3.3.3.3"])
        self.assertEqual(result["watch"]["baseline"], ["ip:3.3.3.3"])

    def test_public_results_are_json_safe(self):
        row = add_watch(
            self.config,
            "domain",
            "json.example",
            options={"path": Path("/tmp/somewhere"), "nested": {"n": 1}},
        )
        self.assertEqual(row["options"]["path"], "/tmp/somewhere")
        json.dumps(row)
        json.dumps(list_watches(self.config))
        json.dumps(get_watch(self.config, row["id"]))

        orch = FakeOrchestrator(
            self.config,
            outcomes=[make_outcome([("ip", "5.5.5.5", "s1")], dossier_path="/fake/DOSSIER.html")],
        )
        result = run_watch(orch, row, authorized=True, now=FIXED)
        json.dumps(result)
        self.assertIsInstance(result["run"]["result"], dict)
        self.assertEqual(result["run"]["result"]["findings"][0]["value"], "5.5.5.5")
        self.assertIs(result["run"], result["outcome"])

    # -- presentation helpers --------------------------------------------------
    def test_format_new_findings(self):
        items = [
            {"etype": "ip", "value": "8.8.8.8", "source": "s1"},
            {"etype": "domain", "value": "example.org", "source": ""},
        ]
        text = format_new_findings(items)
        self.assertIn("+ [ip] 8.8.8.8 (s1)", text)
        self.assertIn("+ [domain] example.org", text)
        self.assertEqual(format_new_findings([]), "No new findings.")
        self.assertEqual(format_new_findings([], empty="nothing new"), "nothing new")
        limited = format_new_findings(items, limit=1)
        self.assertIn("+ [ip] 8.8.8.8 (s1)", limited)
        self.assertNotIn("example.org", limited)
        self.assertIn("... and 1 more", limited)
        wrapped = {"new_findings": items}
        self.assertIn("8.8.8.8", format_new_findings(wrapped))

    def test_summarize_watch(self):
        row = self.add("summary.example")
        summary = summarize_watch(row)
        self.assertIn("domain", summary)
        self.assertIn("summary.example", summary)
        self.assertIn("every 60m", summary)
        self.assertIn("due now", summary)
        self.assertIn("never run", summary)
        self.assertIn(f"#{row['id']}", summary)

        scheduled = update_watch(self.config, row["id"], next_run_at="2099-01-01T00:00:00+00:00")
        summary = summarize_watch(scheduled)
        self.assertIn("next 2099-01-01T00:00:00+00:00", summary)
        self.assertNotIn("due now", summary)

        self.assertIn("never run", summarize_watch({}))
        self.assertIn("due now", summarize_watch({}))


if __name__ == "__main__":
    unittest.main()
