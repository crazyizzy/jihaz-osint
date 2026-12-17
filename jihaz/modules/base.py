"""Shared module contract for every JIHĀZ OSINT capability.

Module authors implement :class:`OSINTModule` subclasses and expose a
module-level ``MODULE`` instance. Modules must:

* be passive/public-data only (no exploitation, credential use, or access
  bypass);
* never write to the database or filesystem themselves — return a
  :class:`ModuleResult` and let the orchestrator persist it;
* catch per-source failures and report them via ``result.error(...)`` so one
  dead API does not abort the whole operation;
* put human-readable lines in ``sections`` and machine-usable entities in
  ``findings`` (every entity must have a source attribution).
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Status = Literal["ok", "partial", "failed", "skipped"]
Risk = Literal["info", "low", "medium", "high"]

# Recommended entity types (free-form strings are allowed but prefer these):
ENTITY_TYPES = {
    "username", "email", "phone", "domain", "subdomain", "host", "url",
    "ip", "ipv6", "cidr", "asn", "org", "person", "profile", "handle",
    "breach", "cve", "port", "service", "cert", "location", "coordinate",
    "aircraft", "vessel", "wallet", "tx", "onion", "file", "hash",
    "email_header", "pivot", "note", "other",
}


@dataclass
class Finding:
    """One verified, source-attributed entity extracted by a module."""

    etype: str
    value: str
    source: str
    confidence: str = "medium"
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ModuleResult:
    """Structured result returned by every module."""

    key: str = ""
    title: str = ""
    target: str = ""
    sections: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    status: Status = "ok"
    risk: Risk = "info"
    raw: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0

    # -- builders --------------------------------------------------------------
    def add_section(self, name: str, items: list[Any]) -> None:
        """Add a section; values are stringified so reports/AI stay safe."""
        lines = self.sections.setdefault(name, [])
        for item in items or []:
            lines.append("" if item is None else str(item))

    def add_finding(
        self,
        etype: str,
        value: Any,
        source: str,
        *,
        confidence: str = "medium",
        detail: str = "",
    ) -> Finding:
        finding = Finding(
            etype=str(etype),
            value="" if value is None else str(value),
            source=str(source),
            confidence=str(confidence),
            detail=str(detail),
        )
        if finding.value and finding.value not in {"None", "null"}:
            self.findings.append(finding)
        return finding

    def error(self, message: Any) -> None:
        text = str(message)
        if text not in self.errors:
            self.errors.append(text)
        if self.status == "ok":
            self.status = "partial"

    def fail(self, message: Any) -> "ModuleResult":
        self.error(message)
        self.status = "failed"
        return self

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


@dataclass
class ModuleContext:
    """Injected dependencies available to modules."""

    http: Any          # jihaz.net.HttpClient
    config: Any        # jihaz.config.Config
    console: Any = None
    case: Any = None   # jihaz.case.Case | None
    interactive: bool = False


class OSINTModule(ABC):
    """Base class for all capability modules."""

    key: str = ""
    name: str = ""
    description: str = ""
    category: str = "general"      # identity | infrastructure | specialized | meta
    target_label: str = "TARGET"
    option_help: dict[str, str] = {}
    needs_target: bool = True
    order: int = 100

    @abstractmethod
    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Execute the capability and return a structured result."""

    # -- helpers available to subclasses --------------------------------------
    def result(self, target: str, *, title: str | None = None) -> ModuleResult:
        return ModuleResult(
            key=self.key,
            title=title or f"{self.name}: {target}",
            target=str(target),
        )

    def timed_run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Run + stamp duration; convenient entry point for orchestrators."""
        started = time.perf_counter()
        try:
            res = self.run(ctx, target, options or {})
        except Exception as exc:  # noqa: BLE001 - report, never crash orchestrator
            res = self.result(target)
            res.fail(f"{type(exc).__name__}: {exc}")
        res.duration_ms = int((time.perf_counter() - started) * 1000)
        if res.key == "":
            res.key = self.key
        if res.target == "":
            res.target = str(target)
        if res.title == "":
            res.title = f"{self.name}: {target}"
        return res
