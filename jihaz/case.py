"""Case directory management with path-safety guarantees."""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .db import IntelDB
from .util import PathSafetyError, atomic_write, now_stamp, safe_join, slugify, utc_iso

_SAFE_CASE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")


@dataclass
class Case:
    name: str
    path: Path
    module: str = ""
    target: str = ""
    authorized: bool = False
    scope_note: str = ""
    created_at: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def write_text(self, filename: str, text: str) -> Path:
        """Write a file inside the case directory (atomic, path-checked)."""
        target = safe_join(self.path, filename)
        atomic_write(target, text)
        return target

    def write_bytes(self, filename: str, data: bytes) -> Path:
        target = safe_join(self.path, filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def subdir(self, name: str) -> Path:
        path = safe_join(self.path, name)
        path.mkdir(parents=True, exist_ok=True)
        return path


class CaseManager:
    """Creates, resolves and deletes case directories + their DB records."""

    def __init__(self, config: Config, db: IntelDB):
        self.config = config
        self.db = db
        config.base_dir.mkdir(parents=True, exist_ok=True)

    # -- path safety -----------------------------------------------------------
    def case_path(self, name: str) -> Path:
        if not isinstance(name, str) or not _SAFE_CASE_NAME.match(name):
            raise PathSafetyError(f"unsafe case name: {name!r}")
        try:
            path = safe_join(self.config.base_dir, name)
        except PathSafetyError:
            raise
        base = self.config.base_dir.resolve()
        if path == base:
            raise PathSafetyError("case path must not be the base directory")
        return path

    # -- lifecycle -------------------------------------------------------------
    def create(
        self,
        module: str,
        target: str,
        *,
        authorized: bool = False,
        scope_note: str = "",
        case_name: str | None = None,
    ) -> Case:
        """Create a new case directory + DB row; names are sanitized strictly."""
        mod = slugify(module, maxlen=16, default="case")
        tgt = slugify(target, maxlen=40, default="target")
        if case_name:
            if not _SAFE_CASE_NAME.match(case_name):
                raise PathSafetyError(f"unsafe case name: {case_name!r}")
            name = case_name
        else:
            base_name = f"{mod}_{tgt}_{now_stamp()}"
            name = base_name
            counter = 2
            while self.case_path(name).exists() or self.db.get_case(name) is not None:
                name = f"{base_name}_{counter}"
                counter += 1
        path = self.case_path(name)
        path.mkdir(parents=True, exist_ok=True)
        created = utc_iso()
        self.db.upsert_case(
            name,
            module=module,
            target=target,
            authorized=authorized,
            scope_note=scope_note,
            created_at=created,
        )
        return Case(
            name=name,
            path=path,
            module=module,
            target=target,
            authorized=authorized,
            scope_note=scope_note,
            created_at=created,
        )

    def open(self, name: str) -> Case | None:
        try:
            path = self.case_path(name)
        except PathSafetyError:
            return None
        row = self.db.get_case(name)
        if not row and not path.is_dir():
            return None
        if row:
            return Case(
                name=name,
                path=path,
                module=row.get("module", ""),
                target=row.get("target", ""),
                authorized=bool(row.get("authorized", 0)),
                scope_note=row.get("scope_note", ""),
                created_at=row.get("created_at", ""),
            )
        # Legacy directory (pre-v2, no DB row): expose read-only Case view.
        return Case(name=name, path=path, created_at="")

    def list_cases(self, limit: int = 20) -> list[dict[str, Any]]:
        cases = self.db.list_cases(limit)
        if cases:
            return cases
        # Legacy fallback: directories not yet in DB.
        result: list[dict[str, Any]] = []
        try:
            entries = sorted(
                (p for p in self.config.base_dir.iterdir() if p.is_dir() and _SAFE_CASE_NAME.match(p.name)),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            entries = []
        for path in entries[: max(1, int(limit))]:
            result.append(
                {
                    "name": path.name,
                    "created_at": "",
                    "module": path.name.split("_", 1)[0],
                    "target": "",
                    "authorized": 0,
                    "scope_note": "",
                    "status": "legacy",
                    "entity_count": 0,
                    "run_count": 0,
                }
            )
        return result

    def delete(self, name: str) -> bool:
        """Delete one case directory and its DB records; never follows symlinks."""
        try:
            path = self.case_path(name)
        except PathSafetyError:
            return False
        removed = False
        if path.is_symlink():
            path.unlink(missing_ok=True)
            removed = True
        elif path.is_dir():
            shutil.rmtree(path)
            removed = True
        self.db.delete_case(name)
        return removed or True

    def wipe_all(self) -> int:
        """Delete ALL case directories and wipe the DB.

        Unlike v1 this does not stop at the first 20 cases.
        """
        base = self.config.base_dir.resolve()
        removed = 0
        for entry in self.config.base_dir.iterdir():
            if entry.name in {"intel.db", "intel.db-wal", "intel.db-shm", "GRAPH.html"}:
                continue
            try:
                resolved = entry.resolve()
                resolved.relative_to(base)
            except (ValueError, OSError):
                continue
            if entry.is_symlink():
                continue  # never follow or delete symlink targets
            try:
                if entry.is_dir():
                    shutil.rmtree(entry)
                    removed += 1
                elif entry.is_file() and entry.suffix.lower() in {".html", ".json", ".csv", ".md"}:
                    entry.unlink()
            except OSError:
                continue
        self.db.wipe()
        return removed

    def latest_case(self) -> dict[str, Any] | None:
        cases = self.db.list_cases(1)
        return cases[0] if cases else None
