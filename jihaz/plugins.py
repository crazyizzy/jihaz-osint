"""Local plugin discovery for JIHĀZ OSINT modules.

Plugins are ordinary Python files (or package directories) that live in
``~/.config/jihaz/plugins`` by default. Each plugin must expose a module-level
``MODULE`` that is an instance of :class:`jihaz.modules.base.OSINTModule` and
honours the same contract as the built-in modules.

Security model
--------------
Plugins are **arbitrary Python**: importing one executes its top-level code
with the operator's privileges. There is no sandbox, no signature check and no
automatic download/install. Only files the operator trusts should be placed in
the plugin directory. This module only reads the plugin directory and imports
local files; it never writes outside ``scaffold_plugin`` and never fetches
anything over the network.

Discovery is best-effort: import errors, invalid modules and key collisions are
returned as human-readable error strings so a broken plugin cannot crash core
startup.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import sys
from pathlib import Path
from string import Template
from types import ModuleType
from typing import Any, Iterable, Mapping

from .modules.base import OSINTModule

PLUGIN_DIR_ENV = "JIHAZ_PLUGINS_DIR"
DEFAULT_PLUGIN_SUBDIR = (".config", "jihaz", "plugins")

# Categories accepted by the module contract (base.py mentions "meta"; the
# built-in registry also uses "general").
ALLOWED_CATEGORIES = frozenset({"identity", "infrastructure", "specialized", "general", "meta"})

# Conservative key rule for scaffolded plugins: lowercase identifier used as the
# module key and as the file name. Discovery itself only rejects blank keys and
# collisions, so hand-written plugins keep the same freedom as built-ins.
PLUGIN_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
MAX_PLUGIN_KEY_LEN = 64

_MODULE_PREFIX = "_jihaz_plugin_"
_RESOLVING_BUILTINS = False

_AUDIT_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsubprocess\b"), "uses subprocess (process execution)"),
    (re.compile(r"\bshell\s*=\s*True\b"), "uses shell=True"),
    (re.compile(r"\bos\.(?:system|popen)\s*\("), "runs a shell command via os.system/os.popen"),
    (re.compile(r"(?<![\w.])eval\s*\("), "calls eval()"),
    (re.compile(r"(?<![\w.])exec\s*\("), "calls exec()"),
    (re.compile(r"\b__import__\s*\("), "uses dynamic __import__()"),
    (
        re.compile(
            r"\b(?:import|from)\s+(?:urllib|requests|httpx|aiohttp|socket|http\.client|ssl)\b"
        ),
        "imports a network module directly (use ctx.http instead)",
    ),
    (re.compile(r"\burllib\.request\b"), "references urllib.request directly (use ctx.http instead)"),
    (re.compile(r"\bsocket\b"), "references socket directly (use ctx.http instead)"),
    (re.compile(r"\bos\.(?:environ|getenv)\b"), "reads environment variables (possible credential access)"),
    (
        re.compile(r"\b(?:netrc|keyring|cookies?|credentials?|passwords?|secrets?)\b", re.IGNORECASE),
        "references credentials/cookies (possible secret access)",
    ),
]

_PLUGIN_TEMPLATE = Template(
    '''"""Scaffolded JIHĀZ plugin module.

Plugins are arbitrary Python and are not sandboxed: review this file before
loading it. This template performs no network or filesystem I/O by itself.
"""
from __future__ import annotations

from typing import Any

from jihaz.modules.base import ModuleContext, ModuleResult, OSINTModule


class $class_name(OSINTModule):
    """Minimal passive plugin skeleton."""

    key = $key_literal
    name = $name_literal
    description = $description_literal
    category = "specialized"
    target_label = "TARGET"
    order = 900
    needs_target = True
    option_help = $option_help_literal

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        options = options or {}
        result = self.result(target)
        # Replace this skeleton with passive, public-data logic. Fetch only
        # through ctx.http (for example ctx.http.get_json(url)) and read
        # settings through ctx.config. Return data; never write files yourself.
        result.add_section(
            "PLUGIN",
            [
                "Plugin scaffold: no external request was made.",
                f"Target: {target}",
                f"Options: {sorted(options)}",
            ],
        )
        result.raw = {"plugin": True, "target": target}
        return result


MODULE = $class_name()
'''
)


class PluginLoadError(RuntimeError):
    """Raised when a plugin file/package cannot be imported."""


# -- directory resolution ------------------------------------------------------
def plugin_dir() -> Path:
    """Return the plugin directory (``JIHAZ_PLUGINS_DIR`` or the default)."""
    configured = os.environ.get(PLUGIN_DIR_ENV, "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path.home().joinpath(*DEFAULT_PLUGIN_SUBDIR)


def _resolve_dir(directory: str | Path | None) -> Path:
    if directory is None:
        return plugin_dir()
    return Path(directory).expanduser()


def _plugin_entries(root: Path) -> list[Path]:
    """Return plugin files/packages directly inside ``root`` in sorted order.

    Hidden entries, ``__pycache__``, names starting with ``_`` (helper files)
    and symlinked top-level entries are ignored. A package is a directory with
    an ``__init__.py`` or ``plugin.py`` inside it.
    """
    if not root.is_dir():
        return []
    entries: list[Path] = []
    for child in sorted(root.iterdir(), key=lambda item: item.name):
        name = child.name
        if name.startswith(".") or name == "__pycache__" or name.startswith("_"):
            continue
        if child.is_symlink():
            # Do not follow symlinks out of the plugin directory.
            continue
        if child.is_file():
            if child.suffix == ".py":
                entries.append(child)
        elif child.is_dir():
            if (child / "__init__.py").is_file() or (child / "plugin.py").is_file():
                entries.append(child)
    return entries


def _plugin_source(path: str | Path) -> tuple[Path, Path | None]:
    """Resolve a plugin path to (python file, package directory or None)."""
    candidate = Path(path).expanduser()
    if candidate.is_dir():
        for filename in ("__init__.py", "plugin.py"):
            entry = candidate / filename
            if entry.is_file():
                return entry, candidate
        raise PluginLoadError(f"{candidate}: plugin package needs __init__.py or plugin.py")
    if not candidate.exists():
        raise PluginLoadError(f"{candidate}: plugin path does not exist")
    if not candidate.is_file():
        raise PluginLoadError(f"{candidate}: plugin path is not a regular file")
    if candidate.suffix != ".py":
        raise PluginLoadError(f"{candidate}: plugin must be a .py file or package directory")
    return candidate, None


def load_plugin_module(path: str | Path) -> ModuleType:
    """Import one plugin file/package and return the loaded Python module.

    Each plugin gets a deterministic, private module name derived from its
    resolved path, so plugins with the same base name in different directories
    do not collide. The plugin's own directory is appended to ``sys.path`` only
    while the module executes, allowing sibling helper imports at import time;
    it is removed afterwards. Sufficiently determined plugin code can still
    reach into ``sys.path``/``sys.modules`` at runtime, which is one more reason
    plugins are trusted code. Raises :class:`PluginLoadError` with a clear
    message on any import failure.
    """
    entry, package_dir = _plugin_source(path)
    digest = hashlib.sha1(str(entry.resolve()).encode("utf-8")).hexdigest()[:16]
    stem = package_dir.name if package_dir is not None else entry.stem
    safe_stem = re.sub(r"[^A-Za-z0-9_]", "_", stem).strip("_").lower() or "plugin"
    module_name = f"{_MODULE_PREFIX}{safe_stem}_{digest}"
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached

    spec = importlib.util.spec_from_file_location(
        module_name,
        entry,
        submodule_search_locations=[str(package_dir)] if package_dir is not None else None,
    )
    if spec is None or spec.loader is None:
        raise PluginLoadError(f"{entry}: cannot create an import spec")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    import_root = str(package_dir if package_dir is not None else entry.parent)
    added_path = False
    try:
        if import_root not in sys.path:
            # Append (never prepend) so a plugin directory cannot shadow stdlib
            # or the jihaz package while the plugin is being imported.
            sys.path.append(import_root)
            added_path = True
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - report any import failure as a plugin error
        sys.modules.pop(module_name, None)
        raise PluginLoadError(f"{entry}: {type(exc).__name__}: {exc}") from exc
    finally:
        if added_path:
            try:
                sys.path.remove(import_root)
            except ValueError:
                pass
    return module


# -- validation ----------------------------------------------------------------
def validate_plugin_module(module: Any) -> list[str]:
    """Return human-readable contract violations for a plugin ``MODULE``.

    An empty list means the module satisfies the same basic contract the
    built-in registry expects: type, key, name, description, target label,
    callable ``run``, option help and a recognised category.
    """
    if not isinstance(module, OSINTModule):
        return [f"MODULE must be an OSINTModule instance, got {type(module).__name__}"]

    issues: list[str] = []
    key = getattr(module, "key", "")
    if not isinstance(key, str) or not key.strip():
        issues.append("key must be a non-empty string")
    elif any(character.isspace() for character in key):
        issues.append("key must not contain whitespace")

    for attribute in ("name", "description", "target_label"):
        value = getattr(module, attribute, "")
        if not isinstance(value, str) or not value.strip():
            issues.append(f"{attribute} must be a non-empty string")

    if not callable(getattr(module, "run", None)):
        issues.append("run must be callable")

    category = getattr(module, "category", "")
    if category not in ALLOWED_CATEGORIES:
        allowed = ", ".join(sorted(ALLOWED_CATEGORIES))
        issues.append(f"category must be one of {allowed}; got {category!r}")

    option_help = getattr(module, "option_help", None)
    if not isinstance(option_help, dict):
        issues.append("option_help must be a dict mapping option names to help text")
    else:
        bad = sorted(
            str(name)
            for name, text in option_help.items()
            if not isinstance(name, str) or not isinstance(text, str)
        )
        if bad:
            issues.append("option_help keys and values must be strings: " + ", ".join(bad))

    return issues


# -- built-in key reservation --------------------------------------------------
def _builtin_module_keys() -> set[str]:
    """Return built-in module keys for collision checks (best effort).

    Guarded against re-entry: if the registry itself calls plugin discovery
    while it is building its own key set, the inner call sees no reserved keys
    and the outer call still filters collisions.

    Once the registry merges plugin modules into its own result, keys whose
    module class was loaded by this SDK are filtered out so that default
    discovery does not treat a plugin as colliding with itself.
    """
    global _RESOLVING_BUILTINS
    if _RESOLVING_BUILTINS:
        return set()
    _RESOLVING_BUILTINS = True
    try:
        from .modules import discover_modules

        discovered = discover_modules()
        return {
            key
            for key, module in discovered.items()
            if not str(getattr(type(module), "__module__", "") or "").startswith(_MODULE_PREFIX)
        }
    except Exception:  # noqa: BLE001 - a broken registry must not break plugin discovery
        return set()
    finally:
        _RESOLVING_BUILTINS = False


def _reserved_keys(reserved_keys: Iterable[str] | None) -> set[str]:
    if reserved_keys is None:
        return _builtin_module_keys()
    if isinstance(reserved_keys, str):
        return {reserved_keys}
    return {str(key) for key in reserved_keys}


def _inspect_plugin(
    entry: Path,
    reserved: set[str],
    seen: dict[str, str],
) -> tuple[OSINTModule | None, dict[str, str]]:
    """Inspect one plugin entry, returning (module or None, status row)."""
    row = {"path": str(entry), "key": "", "name": "", "error": ""}
    try:
        loaded = load_plugin_module(entry)
    except PluginLoadError as exc:
        row["error"] = str(exc)
        return None, row

    candidate = getattr(loaded, "MODULE", None)
    if candidate is None:
        row["error"] = f"{entry}: no MODULE instance (expected MODULE = <OSINTModule subclass>())"
        return None, row
    if not isinstance(candidate, OSINTModule):
        row["error"] = (
            f"{entry}: MODULE must be an OSINTModule instance, got {type(candidate).__name__}"
        )
        return None, row

    issues = validate_plugin_module(candidate)
    if issues:
        row["error"] = f"{entry}: " + "; ".join(issues)
        return None, row

    key = candidate.key
    row["key"] = key
    row["name"] = candidate.name
    if key in reserved:
        row["error"] = f"{entry}: key {key!r} collides with a built-in module"
        return None, row
    if key in seen:
        row["error"] = f"{entry}: duplicate plugin key {key!r} (already defined by {seen[key]})"
        return None, row
    seen[key] = entry.name
    return candidate, row


# -- discovery / status --------------------------------------------------------
def discover_plugins(
    directory: str | Path | None = None,
    reserved_keys: Iterable[str] | None = None,
) -> tuple[list[OSINTModule], list[str]]:
    """Import plugins from ``directory`` and return ``(modules, errors)``.

    ``directory`` defaults to :func:`plugin_dir`. ``reserved_keys`` defaults to
    the built-in module keys, which plugins may not override. A missing
    directory is simply empty; invalid plugins, import failures and key
    collisions become error strings while the remaining plugins still load.
    Discovery never raises for a bad plugin.
    """
    root = _resolve_dir(directory)
    if root.exists() and not root.is_dir():
        return [], [f"{root}: plugin path is not a directory"]

    reserved = _reserved_keys(reserved_keys)
    seen: dict[str, str] = {}
    modules: list[OSINTModule] = []
    errors: list[str] = []
    try:
        entries = _plugin_entries(root)
    except OSError as exc:
        return [], [f"{root}: cannot read plugin directory: {exc}"]

    for entry in entries:
        module, row = _inspect_plugin(entry, reserved, seen)
        if module is not None:
            modules.append(module)
        elif row["error"]:
            errors.append(row["error"])
    return modules, errors


def plugin_status(directory: str | Path | None = None) -> list[dict[str, str]]:
    """Return one status row per plugin: ``path``, ``key``, ``name``, ``error``.

    Invalid plugins still get a row with empty ``key``/``name`` and a clear
    ``error``. No exception is raised for a missing or unreadable directory;
    those cases return an empty list or a single error row.
    """
    root = _resolve_dir(directory)
    if root.exists() and not root.is_dir():
        return [{"path": str(root), "key": "", "name": "", "error": f"{root}: plugin path is not a directory"}]

    reserved = _reserved_keys(None)
    seen: dict[str, str] = {}
    try:
        entries = _plugin_entries(root)
    except OSError as exc:
        return [{
            "path": str(root),
            "key": "",
            "name": "",
            "error": f"{root}: cannot read plugin directory: {exc}",
        }]

    rows: list[dict[str, str]] = []
    for entry in entries:
        _, row = _inspect_plugin(entry, reserved, seen)
        rows.append(row)
    return rows


# -- registry helper -----------------------------------------------------------
def merge_plugin_modules(
    modules_by_key: Mapping[str, OSINTModule] | None,
    plugins: Iterable[OSINTModule],
) -> dict[str, OSINTModule]:
    """Return a new key -> module map with plugins added without overriding.

    Existing entries (built-ins and earlier plugins) win; a plugin whose key is
    already present is skipped. The input mapping is not mutated.
    """
    merged: dict[str, OSINTModule] = dict(modules_by_key or {})
    for module in plugins:
        key = str(getattr(module, "key", "") or "")
        if not key or key in merged:
            continue
        merged[key] = module
    return merged


# -- scaffolding ---------------------------------------------------------------
def _class_name_for_key(key: str) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", key) if part]
    name = "".join(part[:1].upper() + part[1:] for part in parts) or "Plugin"
    if not name[0].isalpha():
        name = "Plugin" + name
    if not name.endswith("Plugin"):
        name += "Plugin"
    return name


def scaffold_plugin(
    key: str,
    name: str,
    description: str,
    directory: str | Path | None = None,
) -> Path:
    """Write a minimal, safe, offline plugin skeleton and return its path.

    The template exposes a valid ``OSINTModule`` skeleton plus ``MODULE``;
    ``run`` only builds a passive :class:`ModuleResult` and makes no external
    request. ``key`` must match ``^[a-z][a-z0-9_]*$`` (it becomes the file
    name), must not collide with a built-in module key, and the target file must
    not already exist. The directory is created when needed. Only local,
    trusted plugin directories should be used.
    """
    key_text = str(key or "").strip()
    if not PLUGIN_KEY_RE.fullmatch(key_text) or len(key_text) > MAX_PLUGIN_KEY_LEN:
        raise ValueError(
            "plugin key must match ^[a-z][a-z0-9_]*$ and be at most "
            f"{MAX_PLUGIN_KEY_LEN} characters"
        )
    name_text = str(name or "").strip()
    if not name_text:
        raise ValueError("plugin name must be a non-empty string")
    description_text = str(description or "").strip()
    if not description_text:
        raise ValueError("plugin description must be a non-empty string")
    if key_text in _builtin_module_keys():
        raise ValueError(f"plugin key {key_text!r} collides with a built-in module; choose another key")

    root = _resolve_dir(directory)
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{key_text}.py"
    if path.exists():
        raise FileExistsError(f"plugin file already exists: {path}")

    content = _PLUGIN_TEMPLATE.substitute(
        class_name=_class_name_for_key(key_text),
        key_literal=repr(key_text),
        name_literal=repr(name_text),
        description_literal=repr(description_text),
        option_help_literal="{}",
    )
    path.write_text(content, encoding="utf-8")
    return path


# -- advisory static audit -----------------------------------------------------
def audit_plugin_file(path: str | Path) -> list[str]:
    """Statically scan a plugin source file for obviously dangerous patterns.

    This is advisory only: the file is read as text and never imported or
    executed. Each finding is ``"<path>:<line>: <reason>"``. Full-line comments
    are skipped, but strings/continuation lines are not parsed, so expect false
    positives (for example documentation mentioning ``subprocess``). A missing
    or unreadable file returns a single warning line instead of raising.
    """
    candidate = Path(path).expanduser()
    try:
        if not candidate.is_file():
            return [f"{candidate}: not a readable file"]
        text = candidate.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [f"{candidate}: unable to read file: {exc}"]

    warnings: list[str] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        for pattern, message in _AUDIT_RULES:
            if pattern.search(line):
                warnings.append(f"{candidate}:{line_number}: {message}")
    return warnings


__all__ = [
    "ALLOWED_CATEGORIES",
    "DEFAULT_PLUGIN_SUBDIR",
    "PLUGIN_DIR_ENV",
    "PLUGIN_KEY_RE",
    "PluginLoadError",
    "audit_plugin_file",
    "discover_plugins",
    "load_plugin_module",
    "merge_plugin_modules",
    "plugin_dir",
    "plugin_status",
    "scaffold_plugin",
    "validate_plugin_module",
]
