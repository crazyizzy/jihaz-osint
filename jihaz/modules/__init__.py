"""Auto-discovering module registry.

Every ``jihaz/modules/*.py`` file (except ``base.py`` and private helpers
starting with ``_``) may expose a ``MODULE`` instance. Import failures are
recorded instead of crashing startup so one optional dependency cannot take
down the workstation.
"""
from __future__ import annotations

import importlib
import pkgutil
from typing import Any

from .base import Finding, ModuleContext, ModuleResult, OSINTModule

_DISCOVERY_ERRORS: list[str] = []


def discover_modules() -> dict[str, OSINTModule]:
    """Import all module files and return key -> module."""
    global _DISCOVERY_ERRORS
    modules: dict[str, OSINTModule] = {}
    errors: list[str] = []
    for info in pkgutil.iter_modules(__path__):
        name = info.name
        if name == "base" or name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"{__name__}.{name}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}: {type(exc).__name__}: {exc}")
            continue
        candidate = getattr(mod, "MODULE", None)
        if isinstance(candidate, OSINTModule):
            key = candidate.key or name
            if not key:
                errors.append(f"{name}: empty module key")
                continue
            modules[key] = candidate
        elif candidate is not None:
            errors.append(f"{name}: MODULE is not an OSINTModule instance")
        else:
            # Pure helper files (e.g. dnsutil) define no OSINTModule subclass and
            # are skipped. A file that defines a module class but forgets the
            # MODULE export is still reported as a configuration error.
            defines_module_class = any(
                isinstance(value, type)
                and issubclass(value, OSINTModule)
                and value is not OSINTModule
                for value in vars(mod).values()
            )
            if defines_module_class:
                errors.append(f"{name}: no MODULE instance")
    try:
        from ..plugins import discover_plugins, merge_plugin_modules

        plugins, plugin_errors = discover_plugins(reserved_keys=set(modules))
        modules = merge_plugin_modules(modules, plugins)
        errors.extend(plugin_errors)
    except Exception as exc:  # noqa: BLE001 - plugin layer must not break core
        errors.append(f"plugins: {type(exc).__name__}: {exc}")
    _DISCOVERY_ERRORS = errors
    return modules


def discovery_errors() -> list[str]:
    return list(_DISCOVERY_ERRORS)


def get_module(key: str) -> OSINTModule | None:
    return discover_modules().get(key)


def list_modules() -> list[OSINTModule]:
    return sorted(discover_modules().values(), key=lambda m: (m.category, m.order, m.key))


def module_menu() -> list[tuple[str, OSINTModule]]:
    """Return (key, module) pairs for menu/CLI rendering."""
    return [(m.key, m) for m in list_modules()]


__all__ = [
    "Finding",
    "ModuleContext",
    "ModuleResult",
    "OSINTModule",
    "discover_modules",
    "discovery_errors",
    "get_module",
    "list_modules",
    "module_menu",
]
