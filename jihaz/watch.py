"""Local watchlist/monitoring support for JIHĀZ.

A watch is a persisted (module, target, options) entry stored in the same
SQLite database as the intel store (``config.db_path``).  Watches never run
themselves: nothing in this module contacts the network or spawns processes.
Callers explicitly invoke :func:`run_watch` or :func:`run_due` with an
orchestrator they constructed.

Design notes
------------
* New findings are computed by comparing the module's findings for a run with
  the cumulative ``seen_values`` set.  Keys are ``etype:value`` and compared
  case-insensitively.  The first run therefore reports every finding as new;
  subsequent runs only report unseen keys.
* ``seen_values`` is capped at :data:`MAX_SEEN_VALUES` entries (oldest kept).
  Findings beyond the cap are not remembered and will be reported as new on
  later runs.
* ``baseline`` keeps the distinct keys observed on the first run that produced
  any findings; it is informational and never used for diffing.
* Authorization is never implied by a stored watch.  ``run_watch`` passes its
  explicit ``authorized`` flag to the orchestrator; when scope confirmation is
  required and ``authorized=False``, :class:`jihaz.scope.ScopeNotConfirmed`
  propagates and the watch row is left untouched.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .scope import ScopeNotConfirmed
from .util import PathSafetyError, utc_iso

DEFAULT_INTERVAL_MINUTES = 1440
MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 43200
MAX_SEEN_VALUES = 5000

_WATCH_SCHEMA = """
CREATE TABLE IF NOT EXISTS watches(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    interval_minutes INTEGER NOT NULL DEFAULT 1440,
    options_json TEXT NOT NULL DEFAULT '{}',
    scope_note TEXT NOT NULL DEFAULT '',
    authorized INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT '',
    last_run_at TEXT,
    next_run_at TEXT,
    last_status TEXT NOT NULL DEFAULT '',
    last_new_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    seen_values TEXT NOT NULL DEFAULT '[]',
    baseline TEXT NOT NULL DEFAULT '[]'
)
"""

# Columns added after the original table shape; used for lightweight migration.
_WATCH_COLUMNS: dict[str, str] = {
    "module": "TEXT NOT NULL DEFAULT ''",
    "target": "TEXT NOT NULL DEFAULT ''",
    "interval_minutes": "INTEGER NOT NULL DEFAULT 1440",
    "options_json": "TEXT NOT NULL DEFAULT '{}'",
    "scope_note": "TEXT NOT NULL DEFAULT ''",
    "authorized": "INTEGER NOT NULL DEFAULT 0",
    "created_at": "TEXT NOT NULL DEFAULT ''",
    "last_run_at": "TEXT",
    "next_run_at": "TEXT",
    "last_status": "TEXT NOT NULL DEFAULT ''",
    "last_new_count": "INTEGER NOT NULL DEFAULT 0",
    "last_error": "TEXT NOT NULL DEFAULT ''",
    "seen_values": "TEXT NOT NULL DEFAULT '[]'",
    "baseline": "TEXT NOT NULL DEFAULT '[]'",
}

_WATCH_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_watches_next_run ON watches(next_run_at)",
    "CREATE INDEX IF NOT EXISTS idx_watches_created ON watches(created_at)",
)

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class WatchError(RuntimeError):
    """Raised when the watch store cannot be read or written (corrupt DB, I/O)."""


# -- time helpers --------------------------------------------------------------
def _parse_iso(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime; None if invalid."""
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _iso(moment: datetime) -> str:
    """Format an aware datetime as ISO-8601 UTC (seconds precision)."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _coerce_now(now: Any = None) -> datetime:
    """Return an aware UTC datetime for ``now`` (defaults to the current time)."""
    if now is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    moment = _parse_iso(now)
    if moment is None:
        raise ValueError(f"invalid now timestamp: {now!r}")
    return moment.astimezone(timezone.utc).replace(microsecond=0)


def _iso_timestamp(value: Any) -> str:
    """Validate/convert a caller-supplied timestamp and return ISO UTC text."""
    moment = _parse_iso(value)
    if moment is None:
        raise ValueError(f"invalid ISO-8601 timestamp: {value!r}")
    return _iso(moment)


# -- value helpers -------------------------------------------------------------
def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _coerce_id(value: Any) -> int | None:
    """Coerce a watch id to a positive int; return None for invalid ids."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _clamp_interval(value: Any) -> int:
    """Coerce and clamp ``interval_minutes`` into the supported range."""
    if isinstance(value, bool):
        raise ValueError("interval_minutes must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"interval_minutes must be an integer: {value!r}") from exc
    return max(MIN_INTERVAL_MINUTES, min(MAX_INTERVAL_MINUTES, number))


def _validate_target(target: Any) -> str:
    """Return a stripped, non-empty target or raise ValueError."""
    text = "" if target is None else str(target).strip()
    if not text:
        raise ValueError("target must not be empty")
    return text


def _validate_module(module: Any) -> str:
    """Resolve ``module`` through the module registry; return its canonical key."""
    text = "" if module is None else str(module).strip()
    if not text:
        raise ValueError("module is required")
    from .modules import get_module

    found = get_module(text)
    if found is None and text != text.lower():
        found = get_module(text.lower())
    if found is None:
        raise ValueError(f"unknown module: {text!r}")
    return str(getattr(found, "key", "") or text)


def _normalize_options(options: Any) -> dict[str, Any]:
    """Return a JSON-round-tripped options dict; raise ValueError on bad input."""
    if options is None:
        return {}
    if isinstance(options, str):
        try:
            parsed = json.loads(options) if options.strip() else {}
        except (TypeError, ValueError) as exc:
            raise ValueError(f"options must be a JSON object: {options!r}") from exc
        options = parsed
    if not isinstance(options, dict):
        raise ValueError("options must be a mapping")
    try:
        encoded = json.dumps(options, ensure_ascii=False, default=str)
        round_tripped = json.loads(encoded)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"options must be JSON-serializable: {options!r}") from exc
    return round_tripped if isinstance(round_tripped, dict) else {}


def _json_dict(value: Any) -> dict[str, Any]:
    """Best-effort decode of the stored options JSON; invalid data -> {}."""
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _json_list(value: Any) -> list[str]:
    """Best-effort decode of a stored string list; invalid data -> []."""
    if isinstance(value, list):
        items: Any = value
    elif isinstance(value, str) and value.strip():
        try:
            items = json.loads(value)
        except (TypeError, ValueError):
            return []
    else:
        items = []
    if not isinstance(items, list):
        return []
    return [str(item) for item in items if str(item)]


def _dump_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _is_due(next_run_at: Any, now_dt: datetime) -> bool:
    """True when a watch has never been scheduled or its due time has passed."""
    if next_run_at is None or next_run_at == "":
        return True
    parsed = _parse_iso(next_run_at)
    if parsed is None:
        return True
    return parsed <= now_dt


def _resolve_db_path(config: Any) -> Path:
    """Return the SQLite path used for watches (same DB as the intel store)."""
    raw = getattr(config, "db_path", None)
    if raw is None:
        base = getattr(config, "base_dir", None)
        raw = (Path(base) / "intel.db") if base is not None else Path("intel.db")
    return Path(raw).expanduser()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Create the watches table and add any columns missing from older DBs."""
    conn.execute(_WATCH_SCHEMA)
    columns = {
        row[1] for row in conn.execute("PRAGMA table_info(watches)").fetchall()
    }
    if not columns:
        return
    for name, definition in _WATCH_COLUMNS.items():
        if name not in columns:
            conn.execute(f"ALTER TABLE watches ADD COLUMN {name} {definition}")
    for statement in _WATCH_INDEXES:
        conn.execute(statement)


def _row_to_watch(row: Any, now_dt: datetime) -> dict[str, Any]:
    """Convert a SQLite row into the public, JSON-safe watch dict."""
    data = dict(row)
    options = _json_dict(data.get("options_json"))
    seen = _json_list(data.get("seen_values"))
    baseline = _json_list(data.get("baseline"))
    last_run_at = data.get("last_run_at")
    next_run_at = data.get("next_run_at")
    return {
        "id": _coerce_id(data.get("id")),
        "module": str(data.get("module") or ""),
        "target": str(data.get("target") or ""),
        "interval_minutes": _safe_int(data.get("interval_minutes"), DEFAULT_INTERVAL_MINUTES),
        "options": options,
        "scope_note": str(data.get("scope_note") or ""),
        "authorized": bool(data.get("authorized")),
        "created_at": str(data.get("created_at") or ""),
        "last_run_at": str(last_run_at) if last_run_at else None,
        "next_run_at": str(next_run_at) if next_run_at else None,
        "last_status": str(data.get("last_status") or ""),
        "last_new_count": _safe_int(data.get("last_new_count"), 0),
        "last_error": str(data.get("last_error") or ""),
        "seen_values": seen,
        "baseline": baseline,
        "due": _is_due(next_run_at, now_dt),
    }


def _due_sort_key(watch: dict[str, Any]) -> tuple[int, datetime, int]:
    parsed = _parse_iso(watch.get("next_run_at"))
    return (
        0 if parsed is None else 1,
        parsed if parsed is not None else _EPOCH,
        _safe_int(watch.get("id")),
    )


# -- store ---------------------------------------------------------------------
class WatchStore:
    """SQLite-backed watch store bound to ``config.db_path``.

    Each operation opens its own connection, so separate instances (and
    separate processes) observe the same persisted state.  Read operations on
    a missing or corrupt database return empty values instead of raising;
    write operations raise :class:`WatchError` for database/I/O failures.
    Validation errors remain :class:`ValueError`.
    """

    def __init__(self, config: Any):
        self.config = config
        self.path = _resolve_db_path(config)

    # -- connection helpers ----------------------------------------------------
    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        conn: sqlite3.Connection | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.path), timeout=15)
            conn.row_factory = sqlite3.Row
            _ensure_schema(conn)
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        except (sqlite3.DatabaseError, OSError) as exc:
            raise WatchError(f"watch store unavailable at {self.path}: {exc}") from exc
        finally:
            if conn is not None:
                conn.close()

    def _query(self, callback: Any, default: Any) -> Any:
        if not self.path.is_file():
            return default
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self.path), timeout=15)
            conn.row_factory = sqlite3.Row
            _ensure_schema(conn)
            return callback(conn)
        except (sqlite3.DatabaseError, OSError):
            return default
        finally:
            if conn is not None:
                conn.close()

    # -- CRUD ------------------------------------------------------------------
    def add_watch(
        self,
        module: Any,
        target: Any,
        *,
        interval_minutes: Any = DEFAULT_INTERVAL_MINUTES,
        options: Any = None,
        scope_note: Any = "",
        authorized: bool = False,
    ) -> dict[str, Any]:
        """Insert a watch and return its stored row (initially due immediately)."""
        module_key = _validate_module(module)
        target_text = _validate_target(target)
        interval = _clamp_interval(interval_minutes)
        options_dict = _normalize_options(options)
        now_dt = _coerce_now()
        with self._write() as conn:
            cur = conn.execute(
                """INSERT INTO watches(module, target, interval_minutes, options_json,
                                       scope_note, authorized, created_at, next_run_at,
                                       last_status, last_new_count, last_error, seen_values,
                                       baseline)
                   VALUES (?,?,?,?,?,?,?,NULL,'',0,'','[]','[]')""",
                (
                    module_key,
                    target_text,
                    interval,
                    _dump_json(options_dict),
                    str(scope_note or "")[:4000],
                    int(bool(authorized)),
                    utc_iso(),
                ),
            )
            watch_id = int(cur.lastrowid or 0)
        row = self.get_watch(watch_id, now=now_dt)
        if row is None:
            raise WatchError(f"watch {watch_id} was not persisted")
        return row

    def list_watches(self, now: Any = None) -> list[dict[str, Any]]:
        """Return all watches newest first, each with a computed ``due`` flag."""
        now_dt = _coerce_now(now)
        rows = self._query(
            lambda conn: [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM watches ORDER BY datetime(created_at) DESC, id DESC"
                ).fetchall()
            ],
            [],
        )
        return [_row_to_watch(row, now_dt) for row in rows]

    def get_watch(self, watch_id: Any, now: Any = None) -> dict[str, Any] | None:
        """Return one watch by id, or None when missing/corrupt/unparseable."""
        wid = _coerce_id(watch_id)
        if wid is None:
            return None
        now_dt = _coerce_now(now)
        row = self._query(
            lambda conn: conn.execute("SELECT * FROM watches WHERE id = ?", (wid,)).fetchone(),
            None,
        )
        return _row_to_watch(row, now_dt) if row is not None else None

    def remove_watch(self, watch_id: Any) -> bool:
        """Delete a watch; return True only when a row was removed."""
        wid = _coerce_id(watch_id)
        if wid is None or not self.path.is_file():
            return False
        try:
            with self._write() as conn:
                cur = conn.execute("DELETE FROM watches WHERE id = ?", (wid,))
                return cur.rowcount > 0
        except WatchError:
            return False

    def due_watches(self, now: Any = None) -> list[dict[str, Any]]:
        """Return watches whose ``next_run_at`` is due (null/<=now), oldest first."""
        now_dt = _coerce_now(now)
        rows = self._query(
            lambda conn: [dict(row) for row in conn.execute("SELECT * FROM watches").fetchall()],
            [],
        )
        watches = [_row_to_watch(row, now_dt) for row in rows]
        due = [watch for watch in watches if watch["due"]]
        due.sort(key=_due_sort_key)
        return due

    def update_watch(
        self,
        watch_id: Any,
        *,
        module: Any = None,
        target: Any = None,
        interval_minutes: Any = None,
        options: Any = None,
        scope_note: Any = None,
        authorized: bool | None = None,
        next_run_at: Any = None,
        reset_seen: bool = False,
    ) -> dict[str, Any] | None:
        """Update selected fields of a watch; return the updated row or None.

        ``next_run_at`` accepts an ISO string or datetime and is normalised to
        UTC.  ``reset_seen`` clears ``seen_values`` and ``baseline`` so the next
        run reports every finding as new again.
        """
        wid = _coerce_id(watch_id)
        if wid is None:
            return None
        current = self.get_watch(wid)
        if current is None:
            return None
        assignments: list[str] = []
        params: list[Any] = []
        if module is not None:
            assignments.append("module = ?")
            params.append(_validate_module(module))
        if target is not None:
            assignments.append("target = ?")
            params.append(_validate_target(target))
        if interval_minutes is not None:
            assignments.append("interval_minutes = ?")
            params.append(_clamp_interval(interval_minutes))
        if options is not None:
            assignments.append("options_json = ?")
            params.append(_dump_json(_normalize_options(options)))
        if scope_note is not None:
            assignments.append("scope_note = ?")
            params.append(str(scope_note)[:4000])
        if authorized is not None:
            assignments.append("authorized = ?")
            params.append(int(bool(authorized)))
        if next_run_at is not None:
            assignments.append("next_run_at = ?")
            params.append(_iso_timestamp(next_run_at))
        if reset_seen:
            assignments.append("seen_values = '[]'")
            assignments.append("baseline = '[]'")
        if not assignments:
            return current
        with self._write() as conn:
            cur = conn.execute(
                f"UPDATE watches SET {', '.join(assignments)} WHERE id = ?",
                (*params, wid),
            )
            if cur.rowcount == 0:
                return None
        return self.get_watch(wid)

    def record_run(
        self,
        watch_id: Any,
        *,
        status: str,
        new_count: int,
        seen_values: list[str],
        baseline: list[str],
        error: str = "",
        now: Any = None,
    ) -> dict[str, Any] | None:
        """Persist the outcome of one run and schedule the next one."""
        wid = _coerce_id(watch_id)
        if wid is None:
            return None
        now_dt = _coerce_now(now)
        with self._write() as conn:
            row = conn.execute(
                "SELECT interval_minutes FROM watches WHERE id = ?", (wid,)
            ).fetchone()
            if row is None:
                return None
            interval = _clamp_interval(
                _safe_int(row["interval_minutes"], DEFAULT_INTERVAL_MINUTES)
            )
            conn.execute(
                """UPDATE watches
                   SET last_run_at = ?, next_run_at = ?, last_status = ?, last_new_count = ?,
                       last_error = ?, seen_values = ?, baseline = ?
                   WHERE id = ?""",
                (
                    _iso(now_dt),
                    _iso(now_dt + timedelta(minutes=interval)),
                    str(status or "")[:64],
                    int(new_count),
                    str(error or "")[:4000],
                    _dump_json(list(seen_values)),
                    _dump_json(list(baseline)),
                    wid,
                ),
            )
        return self.get_watch(wid, now=now_dt)


# -- module-level store wrappers ----------------------------------------------
def add_watch(
    config: Any,
    module: Any,
    target: Any,
    *,
    interval_minutes: Any = DEFAULT_INTERVAL_MINUTES,
    options: Any = None,
    scope_note: Any = "",
    authorized: bool = False,
) -> dict[str, Any]:
    """Add a watch in ``config.db_path`` and return its row.

    The module is validated against the auto-discovered registry, the target
    must be non-empty, and ``interval_minutes`` is coerced to an integer and
    clamped to 5..43200.  The new watch has ``next_run_at=None`` so it is due
    immediately.  ``authorized``/``scope_note`` are stored as operator
    metadata only; they never authorize a later run by themselves.
    """
    return WatchStore(config).add_watch(
        module,
        target,
        interval_minutes=interval_minutes,
        options=options,
        scope_note=scope_note,
        authorized=authorized,
    )


def list_watches(config: Any, now: Any = None) -> list[dict[str, Any]]:
    """Return all watches newest first, each with a computed ``due`` boolean."""
    return WatchStore(config).list_watches(now=now)


def get_watch(config: Any, watch_id: Any) -> dict[str, Any] | None:
    """Return one watch by id, or None when it does not exist."""
    return WatchStore(config).get_watch(watch_id)


def remove_watch(config: Any, watch_id: Any) -> bool:
    """Delete one watch; True when a row was removed."""
    return WatchStore(config).remove_watch(watch_id)


def update_watch(
    config: Any,
    watch_id: Any,
    *,
    module: Any = None,
    target: Any = None,
    interval_minutes: Any = None,
    options: Any = None,
    scope_note: Any = None,
    authorized: bool | None = None,
    next_run_at: Any = None,
    reset_seen: bool = False,
) -> dict[str, Any] | None:
    """Update selected fields of a watch; None when the watch does not exist."""
    return WatchStore(config).update_watch(
        watch_id,
        module=module,
        target=target,
        interval_minutes=interval_minutes,
        options=options,
        scope_note=scope_note,
        authorized=authorized,
        next_run_at=next_run_at,
        reset_seen=reset_seen,
    )


def due_watches(config: Any, now: Any = None) -> list[dict[str, Any]]:
    """Return watches due at ``now`` (default: current UTC), oldest due first."""
    return WatchStore(config).due_watches(now=now)


# -- run helpers ---------------------------------------------------------------
def _as_watch(watch: Any) -> dict[str, Any]:
    """Normalise a possibly hand-built watch dict for computation."""
    if not isinstance(watch, dict):
        raise TypeError("watch must be a dict")
    data = dict(watch)
    data["id"] = _coerce_id(data.get("id"))
    data["module"] = str(data.get("module") or "")
    data["target"] = str(data.get("target") or "")
    data["interval_minutes"] = _clamp_interval(
        data.get("interval_minutes", DEFAULT_INTERVAL_MINUTES)
    )
    data["options"] = _json_dict(data.get("options", data.get("options_json")))
    data["seen_values"] = _json_list(data.get("seen_values"))
    data["baseline"] = _json_list(data.get("baseline"))
    data["authorized"] = bool(data.get("authorized", False))
    return data


def _extract_status(outcome: Any) -> str:
    result = outcome.get("result") if isinstance(outcome, dict) else outcome
    status: Any = None
    if result is not None:
        if isinstance(result, dict):
            status = result.get("status")
        else:
            status = getattr(result, "status", None)
    if not status and isinstance(outcome, dict):
        status = outcome.get("status")
    text = str(status or "ok").strip().lower()
    return text or "ok"


def _extract_error(outcome: Any, status: str) -> str:
    result = outcome.get("result") if isinstance(outcome, dict) else outcome
    errors: Any = None
    if result is not None:
        errors = result.get("errors") if isinstance(result, dict) else getattr(result, "errors", None)
    parts: list[str] = []
    if isinstance(errors, str) and errors:
        parts.append(errors)
    elif errors:
        parts.extend(str(item) for item in errors if item)
    if isinstance(outcome, dict):
        for key in ("error", "dossier_error", "ai_error"):
            value = outcome.get(key)
            if value:
                parts.append(str(value))
    unique: list[str] = []
    for part in parts:
        if part and part not in unique:
            unique.append(part)
    if not unique and status == "failed":
        unique.append("module reported status 'failed'")
    return "\n".join(unique)[:4000]


def _extract_findings(outcome: Any) -> list[dict[str, str]]:
    """Normalise findings from a run outcome (ModuleResult, dicts, entities)."""
    result: Any = outcome
    if isinstance(outcome, dict):
        result = outcome.get("result")
    items: Any = None
    if result is not None:
        items = getattr(result, "findings", None)
        if items is None and isinstance(result, dict):
            items = result.get("findings")
    if items is None and isinstance(outcome, dict):
        items = outcome.get("findings")
        if items is None:
            items = outcome.get("entities")
    if not items:
        return []
    findings: list[dict[str, str]] = []
    for item in items:
        if isinstance(item, dict):
            etype = item.get("etype") or item.get("type") or "other"
            value = item.get("value")
            if value is None:
                value = item.get("val", "")
            source = item.get("source") or item.get("src") or ""
            confidence = item.get("confidence", "medium")
            detail = item.get("detail", "")
        else:
            etype = getattr(item, "etype", "other")
            value = getattr(item, "value", "")
            source = getattr(item, "source", "")
            confidence = getattr(item, "confidence", "medium")
            detail = getattr(item, "detail", "")
        etype_text = str(etype or "other").strip() or "other"
        value_text = "" if value is None else str(value).strip()
        if not value_text:
            continue
        findings.append(
            {
                "etype": etype_text,
                "value": value_text,
                "source": str(source or ""),
                "confidence": str(confidence or ""),
                "detail": str(detail or ""),
            }
        )
    return findings


def _finding_key(finding: dict[str, Any]) -> str:
    etype = str(finding.get("etype") or "").strip().lower()
    value = str(finding.get("value") or "").strip().lower()
    if not etype or not value:
        return ""
    return f"{etype}:{value}"


def _merge_seen(existing: list[str], new_keys: list[str]) -> list[str]:
    """Append unseen keys, preserving insertion order and enforcing the cap."""
    seen: list[str] = []
    known: set[str] = set()
    for key in existing:
        if key not in known and len(seen) < MAX_SEEN_VALUES:
            seen.append(key)
            known.add(key)
    for key in new_keys:
        if key not in known and len(seen) < MAX_SEEN_VALUES:
            seen.append(key)
            known.add(key)
    return seen


def _json_safe(value: Any) -> Any:
    """Recursively convert a value into JSON-serializable primitives."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            return _json_safe(to_dict())
        except Exception:  # noqa: BLE001 - fall through to text rendering
            pass
    return str(value)


def _sanitize_outcome(outcome: Any) -> dict[str, Any]:
    if isinstance(outcome, dict):
        return {str(key): _json_safe(value) for key, value in outcome.items()}
    return {"result": _json_safe(outcome)}


def _apply_run_fields(
    watch: dict[str, Any],
    *,
    now_dt: datetime,
    interval: int,
    status: str,
    new_count: int,
    seen_values: list[str],
    baseline: list[str],
    error: str,
) -> dict[str, Any]:
    updated = dict(watch)
    updated.update(
        {
            "last_run_at": _iso(now_dt),
            "next_run_at": _iso(now_dt + timedelta(minutes=interval)),
            "last_status": status,
            "last_new_count": int(new_count),
            "last_error": error,
            "seen_values": seen_values,
            "baseline": baseline,
            "due": False,
        }
    )
    return updated


def run_watch(
    orch: Any,
    watch: dict[str, Any],
    *,
    authorized: bool = False,
    write_report: bool = True,
    ai: bool = False,
    now: Any = None,
    config: Any = None,
) -> dict[str, Any]:
    """Run one watch through ``orch.run_module`` and update the watch row.

    The orchestrator is called with ``interaction="json"`` and with both
    ``authorized`` and ``assume_yes`` set to ``authorized``.  If scope
    confirmation is required and ``authorized`` is False,
    :class:`jihaz.scope.ScopeNotConfirmed` propagates unchanged and the watch
    row is not modified.  :class:`jihaz.util.PathSafetyError` likewise
    propagates.  Other exceptions from ``run_module`` are caught, recorded as
    ``last_status="error"`` and still advance the schedule.  A module that
    reports ``failed``/``partial`` via its result is recorded with that status,
    its findings (if any) still count toward the seen set, and the schedule
    still advances.

    The watch row is stored in ``config.db_path`` when an explicit ``config``
    is given, falling back to ``orch.config``; if neither is available the run
    still computes new findings but cannot persist the update.

    Returns a JSON-safe dict with keys ``watch``, ``case``, ``new_findings``,
    ``total_findings``, ``status``, ``error``, ``dossier_path``, ``inserted``,
    ``run`` and ``outcome`` (the last two are the same sanitized outcome).
    """
    if not isinstance(watch, dict):
        raise TypeError("watch must be a dict")
    now_dt = _coerce_now(now)
    current = _as_watch(watch)
    store_config = config if config is not None else getattr(orch, "config", None)
    store = WatchStore(store_config) if store_config is not None else None
    watch_id = current["id"]
    if watch_id is not None and store is not None:
        stored = store.get_watch(watch_id, now=now_dt)
        if stored is not None:
            current = stored
    interval = _clamp_interval(current["interval_minutes"])
    options = _normalize_options(current.get("options"))
    seen_before = set(current["seen_values"])

    try:
        outcome = orch.run_module(
            current["module"],
            current["target"],
            options=options,
            authorized=authorized,
            assume_yes=authorized,
            interaction="json",
            ai=ai,
            write_report=write_report,
        )
    except (ScopeNotConfirmed, PathSafetyError):
        raise
    except Exception as exc:  # noqa: BLE001 - a failed watch run must not crash the caller
        error = f"{type(exc).__name__}: {exc}"
        updated = _apply_run_fields(
            current,
            now_dt=now_dt,
            interval=interval,
            status="error",
            new_count=0,
            seen_values=list(current["seen_values"]),
            baseline=list(current["baseline"]),
            error=error,
        )
        if watch_id is not None and store is not None:
            saved = store.record_run(
                watch_id,
                status="error",
                new_count=0,
                seen_values=updated["seen_values"],
                baseline=updated["baseline"],
                error=error,
                now=now_dt,
            )
            if saved is not None:
                updated = saved
        return {
            "watch": updated,
            "case": None,
            "new_findings": [],
            "total_findings": 0,
            "status": "error",
            "error": error,
            "dossier_path": None,
            "inserted": 0,
            "run": None,
            "outcome": None,
        }

    findings = _extract_findings(outcome)
    unique: dict[str, dict[str, str]] = {}
    for finding in findings:
        key = _finding_key(finding)
        if key and key not in unique:
            unique[key] = {**finding, "key": key}
    new_findings = [item for key, item in unique.items() if key not in seen_before]
    new_keys = [item["key"] for item in new_findings]
    status = _extract_status(outcome)
    error = _extract_error(outcome, status)
    seen_after = _merge_seen(current["seen_values"], new_keys)
    baseline = current["baseline"] or list(unique.keys())
    dossier_path = None
    case = None
    if isinstance(outcome, dict):
        raw_path = outcome.get("dossier_path")
        dossier_path = str(raw_path) if raw_path is not None else None
        case = outcome.get("case")

    updated = _apply_run_fields(
        current,
        now_dt=now_dt,
        interval=interval,
        status=status,
        new_count=len(new_findings),
        seen_values=seen_after,
        baseline=baseline,
        error=error,
    )
    if watch_id is not None and store is not None:
        saved = store.record_run(
            watch_id,
            status=status,
            new_count=len(new_findings),
            seen_values=seen_after,
            baseline=baseline,
            error=error,
            now=now_dt,
        )
        if saved is not None:
            updated = saved

    run_summary = _sanitize_outcome(outcome)
    return {
        "watch": updated,
        "case": _json_safe(case),
        "new_findings": new_findings,
        "total_findings": len(findings),
        "status": status,
        "error": error,
        "dossier_path": dossier_path,
        "inserted": _safe_int(run_summary.get("inserted"), 0),
        "run": run_summary,
        "outcome": run_summary,
    }


def run_due(
    config: Any,
    orch: Any,
    *,
    authorized: bool = False,
    write_report: bool = True,
    ai: bool = False,
    now: Any = None,
) -> list[dict[str, Any]]:
    """Run every due watch in due order and return their :func:`run_watch` results.

    Authorization errors (:class:`ScopeNotConfirmed`) and path-safety errors
    propagate from the watch that raised them, stopping the batch.  Other
    failures are reported in that watch's result and the batch continues.
    """
    due = WatchStore(config).due_watches(now=now)
    results: list[dict[str, Any]] = []
    for watch in due:
        results.append(
            run_watch(
                orch,
                watch,
                authorized=authorized,
                write_report=write_report,
                ai=ai,
                now=now,
                config=config,
            )
        )
    return results


# -- presentation helpers ------------------------------------------------------
def format_new_findings(
    new_findings: Any,
    *,
    limit: int = 20,
    empty: str = "No new findings.",
) -> str:
    """Render new findings as concise lines for CLI/TUI output.

    Accepts a :func:`run_watch` result dict (its ``new_findings`` are used), a
    list of finding dicts, or an iterable of finding objects.  Output is capped
    at ``limit`` lines with a trailing ``... and N more`` marker; ``empty`` is
    returned when nothing is new.
    """
    if isinstance(new_findings, dict):
        items: Any = list(new_findings.get("new_findings") or [])
    else:
        items = list(new_findings or [])
    if not items:
        return empty
    limit = max(1, int(limit))
    lines: list[str] = []
    for item in items[:limit]:
        if isinstance(item, dict):
            etype = item.get("etype") or item.get("type") or "other"
            value = item.get("value")
            if value is None:
                value = item.get("val", "")
            source = item.get("source") or item.get("src") or ""
        else:
            etype = getattr(item, "etype", "other")
            value = getattr(item, "value", "")
            source = getattr(item, "source", "")
        line = f"+ [{etype}] {value}"
        if source:
            line += f" ({source})"
        lines.append(line)
    remaining = len(items) - limit
    if remaining > 0:
        lines.append(f"... and {remaining} more")
    return "\n".join(lines)


def summarize_watch(watch: dict[str, Any]) -> str:
    """Return a one-line human summary of a watch row for CLI/TUI listing."""
    data = watch if isinstance(watch, dict) else {}
    watch_id = data.get("id")
    module = str(data.get("module") or "?")
    target = str(data.get("target") or "?")
    try:
        interval = _clamp_interval(data.get("interval_minutes", DEFAULT_INTERVAL_MINUTES))
    except ValueError:
        interval = DEFAULT_INTERVAL_MINUTES
    if "due" in data:
        due = bool(data.get("due"))
    else:
        due = _is_due(data.get("next_run_at"), _coerce_now())
    if due:
        schedule = "due now"
    else:
        next_run = data.get("next_run_at")
        schedule = f"next {next_run}" if next_run else "due now"
    last_status = str(data.get("last_status") or "").strip()
    last_run = data.get("last_run_at")
    if last_status:
        last = f"last {last_status}"
        if last_run:
            last += f" at {last_run}"
    else:
        last = "never run"
    new_count = _safe_int(data.get("last_new_count"), 0)
    prefix = f"#{watch_id} " if watch_id is not None else ""
    return (
        f"{prefix}{module} {target} — every {interval}m — {schedule} — "
        f"{last} — new {new_count}"
    )


__all__ = [
    "DEFAULT_INTERVAL_MINUTES",
    "MAX_INTERVAL_MINUTES",
    "MAX_SEEN_VALUES",
    "MIN_INTERVAL_MINUTES",
    "WatchError",
    "WatchStore",
    "add_watch",
    "due_watches",
    "format_new_findings",
    "get_watch",
    "list_watches",
    "remove_watch",
    "run_due",
    "run_watch",
    "summarize_watch",
    "update_watch",
]
