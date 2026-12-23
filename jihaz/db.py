"""Persistent intel store: cases, entities, runs, with optional FTS5 search."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .util import utc_iso


_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
    name TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    module TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    authorized INTEGER NOT NULL DEFAULT 0,
    scope_note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS entities(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_name TEXT NOT NULL,
    ts TEXT NOT NULL,
    etype TEXT NOT NULL,
    val TEXT NOT NULL,
    src TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'medium',
    detail TEXT NOT NULL DEFAULT '',
    UNIQUE(case_name, etype, val, src)
);
CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_name);
CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(etype);
CREATE INDEX IF NOT EXISTS idx_entities_val ON entities(val);
CREATE TABLE IF NOT EXISTS runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_name TEXT NOT NULL,
    module TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_runs_case ON runs(case_name);
CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at);
"""

_FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS entities_fts USING fts5(
    val, src, etype, case_name,
    content='entities', content_rowid='id', tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS entities_ai AFTER INSERT ON entities BEGIN
    INSERT INTO entities_fts(rowid, val, src, etype, case_name)
    VALUES (new.id, new.val, new.src, new.etype, new.case_name);
END;
CREATE TRIGGER IF NOT EXISTS entities_ad AFTER DELETE ON entities BEGIN
    INSERT INTO entities_fts(entities_fts, rowid, val, src, etype, case_name)
    VALUES ('delete', old.id, old.val, old.src, old.etype, old.case_name);
END;
CREATE TRIGGER IF NOT EXISTS entities_au AFTER UPDATE ON entities BEGIN
    INSERT INTO entities_fts(entities_fts, rowid, val, src, etype, case_name)
    VALUES ('delete', old.id, old.val, old.src, old.etype, old.case_name);
    INSERT INTO entities_fts(rowid, val, src, etype, case_name)
    VALUES (new.id, new.val, new.src, new.etype, new.case_name);
END;
"""


class IntelDB:
    """Thread-safe SQLite wrapper (one connection per operation)."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = str(Path(path).expanduser())
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._fts = True
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @contextmanager
    def _cursor(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._cursor() as conn:
            try:
                conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.DatabaseError:
                pass
            conn.executescript(_SCHEMA)
            migrated = False
            columns = {
                row[1] for row in conn.execute("PRAGMA table_info(entities)").fetchall()
            }
            if columns:
                if "confidence" not in columns:
                    conn.execute(
                        "ALTER TABLE entities ADD COLUMN confidence TEXT NOT NULL DEFAULT 'medium'"
                    )
                    migrated = True
                if "detail" not in columns:
                    conn.execute(
                        "ALTER TABLE entities ADD COLUMN detail TEXT NOT NULL DEFAULT ''"
                    )
                    migrated = True
                try:
                    conn.execute(
                        "DELETE FROM entities WHERE id NOT IN "
                        "(SELECT MIN(id) FROM entities GROUP BY case_name, etype, val, src)"
                    )
                    conn.execute(
                        "CREATE UNIQUE INDEX IF NOT EXISTS idx_entities_unique "
                        "ON entities(case_name, etype, val, src)"
                    )
                except sqlite3.DatabaseError:
                    pass
            if self._fts:
                try:
                    conn.executescript(_FTS_SCHEMA)
                    if migrated:
                        try:
                            conn.execute("INSERT INTO entities_fts(entities_fts) VALUES('rebuild')")
                        except sqlite3.DatabaseError:
                            pass
                except sqlite3.OperationalError:
                    self._fts = False

    # -- cases -----------------------------------------------------------------
    def upsert_case(
        self,
        name: str,
        *,
        module: str = "",
        target: str = "",
        authorized: bool = False,
        scope_note: str = "",
        created_at: str | None = None,
        status: str = "open",
    ) -> None:
        with self._cursor() as conn:
            conn.execute(
                """INSERT INTO cases(name, created_at, module, target, authorized, scope_note, status)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(name) DO UPDATE SET
                     module=excluded.module, target=excluded.target,
                     authorized=excluded.authorized, scope_note=excluded.scope_note,
                     status=excluded.status""",
                (name, created_at or utc_iso(), module, target, int(bool(authorized)), scope_note, status),
            )

    def get_case(self, name: str) -> dict[str, Any] | None:
        with self._cursor() as conn:
            row = conn.execute("SELECT * FROM cases WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else None

    def set_case_status(self, name: str, status: str) -> None:
        with self._cursor() as conn:
            conn.execute("UPDATE cases SET status = ? WHERE name = ?", (status, name))

    def list_cases(self, limit: int = 20) -> list[dict[str, Any]]:
        """Newest cases first (ordered by creation time, not name)."""
        with self._cursor() as conn:
            rows = conn.execute(
                """SELECT c.*,
                          (SELECT COUNT(*) FROM entities e WHERE e.case_name = c.name) AS entity_count,
                          (SELECT COUNT(*) FROM runs r WHERE r.case_name = c.name) AS run_count
                   FROM cases c
                   ORDER BY datetime(c.created_at) DESC, c.name DESC
                   LIMIT ?""",
                (max(1, int(limit)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_case(self, name: str) -> None:
        with self._cursor() as conn:
            conn.execute("DELETE FROM entities WHERE case_name = ?", (name,))
            conn.execute("DELETE FROM runs WHERE case_name = ?", (name,))
            conn.execute("DELETE FROM cases WHERE name = ?", (name,))

    def wipe(self) -> None:
        with self._cursor() as conn:
            conn.execute("DELETE FROM entities")
            conn.execute("DELETE FROM runs")
            conn.execute("DELETE FROM cases")
            if self._fts:
                try:
                    conn.execute("INSERT INTO entities_fts(entities_fts) VALUES('rebuild')")
                except sqlite3.DatabaseError:
                    pass

    # -- entities --------------------------------------------------------------
    def add_entity(
        self,
        case_name: str,
        etype: str,
        val: str,
        src: str,
        *,
        confidence: str = "medium",
        detail: str = "",
        ts: str | None = None,
    ) -> bool:
        """Insert an entity (deduplicated per case/etype/value/source).

        Returns True when a new row was inserted.
        """
        value = "" if val is None else str(val)
        if not value or value == "None":
            return False
        with self._cursor() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO cases(name, created_at) VALUES (?,?)",
                (case_name, utc_iso()),
            )
            cur = conn.execute(
                """INSERT OR IGNORE INTO entities(case_name, ts, etype, val, src, confidence, detail)
                   VALUES (?,?,?,?,?,?,?)""",
                (case_name, ts or utc_iso(), etype, value, src, confidence, detail),
            )
            return cur.rowcount > 0

    def add_entities(self, case_name: str, findings: list[Any]) -> int:
        """Bulk insert Finding-like objects or dicts. Returns inserted count."""
        inserted = 0
        for item in findings:
            if isinstance(item, dict):
                etype = item.get("etype", "other")
                val = item.get("value", "")
                src = item.get("source", "unknown")
                confidence = item.get("confidence", "medium")
                detail = item.get("detail", "")
            else:
                etype = getattr(item, "etype", "other")
                val = getattr(item, "value", "")
                src = getattr(item, "source", "unknown")
                confidence = getattr(item, "confidence", "medium")
                detail = getattr(item, "detail", "")
            if self.add_entity(case_name, etype, val, src, confidence=confidence, detail=detail):
                inserted += 1
        return inserted

    def entities_for_case(self, case_name: str, limit: int = 2000) -> list[dict[str, Any]]:
        with self._cursor() as conn:
            rows = conn.execute(
                "SELECT * FROM entities WHERE case_name = ? ORDER BY id ASC LIMIT ?",
                (case_name, max(1, int(limit))),
            ).fetchall()
        return [dict(r) for r in rows]

    def query_entities(self, query: str = "", *, case: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Search entities. Uses FTS5 when available, LIKE otherwise."""
        query = (query or "").strip()
        limit = max(1, int(limit))
        with self._cursor() as conn:
            if query and self._fts:
                tokens = re.findall(r"[\w@.\-]+", query)
                if tokens:
                    match = " AND ".join('"' + t.replace('"', '""') + '"' for t in tokens)
                    try:
                        rows = conn.execute(
                            """SELECT e.* FROM entities e
                               JOIN entities_fts f ON f.rowid = e.id
                               WHERE entities_fts MATCH ?
                                 AND (? IS NULL OR e.case_name = ?)
                               ORDER BY e.id DESC LIMIT ?""",
                            (match, case, case, limit),
                        ).fetchall()
                        return [dict(r) for r in rows]
                    except sqlite3.DatabaseError:
                        pass
            pattern = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            rows = conn.execute(
                """SELECT * FROM entities
                   WHERE (? = '' OR val LIKE ? ESCAPE '\\' OR src LIKE ? ESCAPE '\\' OR etype LIKE ? ESCAPE '\\')
                     AND (? IS NULL OR case_name = ?)
                   ORDER BY id DESC LIMIT ?""",
                (query, pattern, pattern, pattern, case, case, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # -- runs ------------------------------------------------------------------
    def add_run(
        self,
        case_name: str,
        module: str,
        target: str,
        *,
        status: str,
        started_at: str,
        finished_at: str,
        error: str = "",
        result_json: Any = "",
    ) -> int:
        if not isinstance(result_json, str):
            result_json = json.dumps(result_json, ensure_ascii=False, default=str)
        with self._cursor() as conn:
            cur = conn.execute(
                """INSERT INTO runs(case_name, module, target, status, started_at, finished_at, error, result_json)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (case_name, module, target, status, started_at, finished_at, error[:2000], result_json[:200_000]),
            )
            return int(cur.lastrowid or 0)

    def runs_for_case(self, case_name: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._cursor() as conn:
            rows = conn.execute(
                "SELECT * FROM runs WHERE case_name = ? ORDER BY id DESC LIMIT ?",
                (case_name, max(1, int(limit))),
            ).fetchall()
        return [dict(r) for r in rows]

    # -- aggregate / export ----------------------------------------------------
    def case_bundle(self, case_name: str) -> dict[str, Any] | None:
        case = self.get_case(case_name)
        if not case:
            return None
        return {
            "case": case,
            "entities": self.entities_for_case(case_name),
            "runs": self.runs_for_case(case_name),
            "exported_at": utc_iso(),
        }

    def stats(self) -> dict[str, Any]:
        with self._cursor() as conn:
            counts = {
                "cases": conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0],
                "entities": conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0],
                "runs": conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
            }
            by_type = {
                row[0]: row[1]
                for row in conn.execute("SELECT etype, COUNT(*) FROM entities GROUP BY etype ORDER BY COUNT(*) DESC").fetchall()
            }
        try:
            size = Path(self.path).stat().st_size
        except OSError:
            size = 0
        return {"path": self.path, "fts": self._fts, "db_bytes": size, "counts": counts, "by_type": by_type}
