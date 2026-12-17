"""Shared offline test helpers for the JIHĀZ test suite.

Nothing here performs network I/O or writes outside caller-provided temporary
directories.  Importing this module only puts the repository root on
``sys.path`` so the tests work regardless of the current working directory.
"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from jihaz.config import Config  # noqa: E402
from jihaz.modules.base import ModuleContext, ModuleResult  # noqa: E402
from jihaz.net import HttpError  # noqa: E402

_UNSET = object()

# A plain module context Config whose base dir does not exist on disk.
_DEFAULT_CONFIG_DIR = Path(tempfile.gettempdir()) / "jihaz-tests-config"


def make_config(base_dir: str | Path | None = None, **overrides: Any) -> Config:
    """Build a deterministic Config suitable for offline module runs."""
    config = Config(
        base_dir=Path(base_dir) if base_dir is not None else _DEFAULT_CONFIG_DIR,
        rate_limit=0,
        max_retries=0,
        timeout=1,
    )
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


class FakeHttp:
    """In-memory stand-in for :class:`jihaz.net.HttpClient`.

    Routes are ``(pattern, value)`` pairs checked in order.  ``pattern`` is a
    substring or a callable taking the URL.  ``value`` may be the return value,
    an exception instance (raised), or a callable taking the URL.  Unmatched
    requests raise ``HttpError(status=404)`` by default, or use the supplied
    ``*_default`` behaviour.  All calls are recorded for assertions.
    """

    def __init__(
        self,
        *,
        json_routes: list[tuple[Any, Any]] | None = None,
        text_routes: list[tuple[Any, Any]] | None = None,
        post_routes: list[tuple[Any, Any]] | None = None,
        json_default: Any = _UNSET,
        text_default: Any = _UNSET,
        post_default: Any = _UNSET,
        tor_enabled: bool = False,
        tor_verified: bool = False,
    ) -> None:
        self.json_routes = list(json_routes or [])
        self.text_routes = list(text_routes or [])
        self.post_routes = list(post_routes or [])
        self.json_default = json_default
        self.text_default = text_default
        self.post_default = post_default
        self.tor_enabled = bool(tor_enabled)
        self.tor_verified = bool(tor_verified)
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    # -- recording -------------------------------------------------------------
    def _record(self, method: str, url: str, payload: Any = None, **kwargs: Any) -> None:
        entry: dict[str, Any] = {"method": method, "url": url, "kwargs": dict(kwargs)}
        if payload is not None:
            entry["payload"] = payload
        with self._lock:
            self.calls.append(entry)

    @property
    def urls(self) -> list[str]:
        """Every requested URL, in call order."""
        with self._lock:
            return [entry["url"] for entry in self.calls]

    def calls_for(self, substring: str) -> list[dict[str, Any]]:
        with self._lock:
            return [entry for entry in self.calls if substring in entry["url"]]

    # -- routing ---------------------------------------------------------------
    @staticmethod
    def _matches(pattern: Any, url: str) -> bool:
        if callable(pattern):
            return bool(pattern(url))
        return str(pattern) in url

    @staticmethod
    def _value(value: Any, url: str) -> Any:
        if isinstance(value, BaseException):
            raise value
        if callable(value):
            return value(url)
        return value

    def _resolve(self, routes: list[tuple[Any, Any]], default: Any, url: str) -> Any:
        for pattern, value in routes:
            if self._matches(pattern, url):
                return self._value(value, url)
        if default is _UNSET:
            raise HttpError(f"no fixture for {url}", url=url, status=404)
        return self._value(default, url)

    # -- HttpClient surface used by modules -----------------------------------
    def get(self, url: str, **kwargs: Any) -> str:
        self._record("GET", url, **kwargs)
        value = self._resolve(self.text_routes, self.text_default, url)
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        if not isinstance(value, str):
            raise AssertionError(f"FakeHttp text fixture for {url} must be str/bytes, got {type(value).__name__}")
        return value

    def get_bytes(self, url: str, **kwargs: Any) -> bytes:
        self._record("GET_BYTES", url, **kwargs)
        value = self._resolve(self.text_routes, self.text_default, url)
        if isinstance(value, str):
            return value.encode("utf-8")
        if not isinstance(value, bytes):
            raise AssertionError(f"FakeHttp bytes fixture for {url} must be str/bytes, got {type(value).__name__}")
        return value

    def get_json(self, url: str, **kwargs: Any) -> Any:
        self._record("GET_JSON", url, **kwargs)
        value = self._resolve(self.json_routes, self.json_default, url)
        if isinstance(value, (str, bytes)):
            return json.loads(value)
        return value

    def post_json(self, url: str, payload: Any, **kwargs: Any) -> Any:
        self._record("POST_JSON", url, payload=payload, **kwargs)
        value = self._resolve(self.post_routes or self.json_routes, self.post_default, url)
        if isinstance(value, (str, bytes)):
            return json.loads(value)
        return value


def make_ctx(http: Any, config: Config | None = None, **kwargs: Any) -> ModuleContext:
    """Create a ModuleContext with a fake HTTP client and no console/case."""
    return ModuleContext(
        http=http,
        config=config if config is not None else make_config(),
        console=None,
        case=None,
        interactive=False,
        **kwargs,
    )


def finding_tuples(result: ModuleResult) -> set[tuple[str, str, str]]:
    """Return ``(etype, value, source)`` triples for concise assertions."""
    return {(finding.etype, finding.value, finding.source) for finding in result.findings}


def section_text(result: ModuleResult, name: str) -> str:
    """Join one section's lines for substring assertions."""
    return "\n".join(result.sections.get(name, []))


def all_text(result: ModuleResult) -> str:
    """Join all sections, errors and finding values for broad assertions."""
    parts = [section_text(result, name) for name in result.sections]
    parts.extend(result.errors)
    for finding in result.findings:
        parts.extend([finding.etype, finding.value, finding.source, finding.detail])
    return "\n".join(parts)


def fresh_fake() -> FakeHttp:
    """Fake HTTP client where every request is a 404 fixture miss."""
    return FakeHttp()
