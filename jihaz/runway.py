"""Runway: guided passive OSINT pass with bounded automatic pivots."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .util import normalize_domain, normalize_email, normalize_username, parse_ip, strip_ansi

MAX_PIVOTS_PER_RESULT = 6
IMAGE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".tif", ".tiff")
_ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_BTC_RE = re.compile(r"^(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
_PHONE_RE = re.compile(r"^\+\d{7,15}$")
_COORD_RE = re.compile(r"^-?\d{1,3}\.\d+\s*,\s*-?\d{1,3}\.\d+$")


@dataclass
class RunwayStep:
    """One planned module/target pair."""

    module: str
    target: str
    reason: str = ""
    depth: int = 0
    source: str = "seed"
    priority: int = 50
    meta: dict[str, Any] = field(default_factory=dict)

    def dedupe_key(self) -> tuple[str, str]:
        return (self.module, self.target.strip().lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "target": self.target,
            "reason": self.reason,
            "depth": self.depth,
            "source": self.source,
            "priority": self.priority,
        }


def classify_seed(raw: Any) -> tuple[str, str]:
    """Classify one operator-supplied seed into (kind, normalized value)."""
    text = strip_ansi("" if raw is None else str(raw)).strip()
    if not text:
        return "", ""
    if text.lower().startswith(("http://", "https://")):
        return "url", text
    try:
        return "email", normalize_email(text)
    except ValueError:
        pass
    try:
        return "ip", str(parse_ip(text))
    except ValueError:
        pass
    if _PHONE_RE.fullmatch(text):
        return "phone", text
    if _ETH_RE.fullmatch(text) or _BTC_RE.fullmatch(text):
        return "wallet", text
    if _COORD_RE.fullmatch(text) or re.fullmatch(r"[0-9A-Fa-f]{6}", text) or re.fullmatch(r"\d{9}", text):
        return "geoint", text
    try:
        return "domain", normalize_domain(text)
    except ValueError:
        pass
    if text.startswith("@"):
        try:
            return "username", normalize_username(text)
        except ValueError:
            pass
    try:
        path = Path(text).expanduser()
        if path.is_file():
            return "file", str(path)
    except OSError:
        pass
    return "keyword", text


def valid_target_for(module: str, target: str) -> str | None:
    """Return a normalized target when ``module`` can accept it, else None."""
    text = strip_ansi(target).strip()
    if not text:
        return None
    try:
        if module in {"domain", "webarchive"}:
            return normalize_domain(text)
        if module == "email":
            return normalize_email(text)
        if module == "ip":
            return str(parse_ip(text))
        if module in {"username", "github", "telegram", "roblox"}:
            return normalize_username(text)
        if module == "phone":
            return text if _PHONE_RE.fullmatch(text) else None
        if module == "crypto":
            return text if (_ETH_RE.fullmatch(text) or _BTC_RE.fullmatch(text)) else None
        if module == "filemeta":
            path = Path(text).expanduser()
            return str(path) if path.is_file() else None
        if module == "headers":
            path = Path(text).expanduser()
            if path.is_file():
                return str(path)
            if "\n" in text or re.search(r"(?im)^(received|from|return-path|message-id):", text):
                return text
            return None
        if module == "image":
            try:
                parts = urlsplit(text)
            except ValueError:
                return None
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
                return None
            if not parts.path.lower().endswith(IMAGE_EXTENSIONS):
                return None
            return text
        if module == "darkweb":
            return text
        if module == "maigret":
            return normalize_username(text)
        if module == "sherlock":
            return normalize_username(text)
        if module == "holehe":
            return normalize_email(text)
        if module in {"bbot", "subfinder", "assetfinder", "amass", "theharvester"}:
            return normalize_domain(text)
        if module in {"dorks", "search"}:
            return text
    except ValueError:
        return None
    return text if module == "geoint" else None


def _seed_step(module: str, value: str, kind: str, depth: int = 0, priority: int = 50) -> RunwayStep | None:
    target = value
    if module == "dorks" and kind == "username" and not value.startswith("@"):
        target = "@" + value
    normalized = valid_target_for(module, target)
    if module in {"dorks", "search"}:
        normalized = strip_ansi(target).strip() or None
    if not normalized:
        return None
    return RunwayStep(
        module=module,
        target=normalized,
        reason=f"seed classified as {kind}",
        depth=depth,
        source="seed",
        priority=priority,
    )


def initial_steps(seeds: list[str]) -> list[RunwayStep]:
    """Build deterministic initial steps for a list of raw seeds."""
    steps: list[RunwayStep] = []
    seen: set[tuple[str, str]] = set()

    def add(step: RunwayStep | None) -> None:
        if step is None:
            return
        key = step.dedupe_key()
        if key not in seen:
            seen.add(key)
            steps.append(step)

    for raw in seeds:
        kind, value = classify_seed(raw)
        if not kind:
            continue
        mapping = {
            "domain": [("domain", 100), ("webarchive", 65), ("search", 60), ("dorks", 55)],
            "email": [("email", 100), ("search", 80), ("dorks", 55)],
            "username": [
                ("username", 100), ("github", 85), ("telegram", 75), ("roblox", 70),
                ("search", 80), ("dorks", 55),
            ],
            "ip": [("ip", 100), ("search", 60), ("dorks", 50)],
            "phone": [("phone", 100), ("search", 65), ("dorks", 50)],
            "file": [("filemeta", 100)],
            "wallet": [("crypto", 100)],
            "geoint": [("geoint", 100), ("dorks", 50)],
            "keyword": [("search", 90), ("dorks", 65)],
            "url": [("webarchive", 90), ("search", 70), ("dorks", 55)],
        }
        for module, priority in mapping.get(kind, [("dorks", 50)]):
            add(_seed_step(module, value, kind, priority=priority))
        if kind == "keyword" and re.fullmatch(r"[A-Za-z0-9._-]{3,30}", value) and not value.isdigit():
            add(_seed_step("username", value, "handle-like keyword", priority=85))
            add(RunwayStep(module="search", target=value, reason="handle-like keyword", priority=80))
        if kind == "url":
            parts = urlsplit(value)
            host = (parts.hostname or "").strip()
            if host:
                try:
                    add(_seed_step("domain", normalize_domain(host), "URL host", priority=85))
                except ValueError:
                    try:
                        add(_seed_step("ip", str(parse_ip(host)), "URL host IP", priority=85))
                    except ValueError:
                        pass
            if parts.path.lower().endswith(IMAGE_EXTENSIONS):
                add(RunwayStep(
                    module="image", target=value, reason="seed URL looks like an image",
                    depth=0, source="seed", priority=80,
                ))
    return steps


def pivot_steps_for(result: Any, depth: int, *, max_depth: int = 2) -> list[RunwayStep]:
    """Extract bounded, typed pivot steps from a completed module result."""
    if depth >= max_depth:
        return []
    findings = list(getattr(result, "findings", None) or [])
    key = str(getattr(result, "key", "module") or "module")
    steps: list[RunwayStep] = []
    seen: set[tuple[str, str]] = set()

    def add(module: str, target: str, why: str, priority: int = 60) -> None:
        normalized = valid_target_for(module, target)
        if not normalized:
            return
        step = RunwayStep(
            module=module, target=normalized, reason=f"{why} ({key})",
            depth=depth + 1, source="pivot", priority=priority,
        )
        if step.dedupe_key() not in seen and len(steps) < MAX_PIVOTS_PER_RESULT:
            seen.add(step.dedupe_key())
            steps.append(step)

    counts = {"email": 0, "domain": 0, "ip": 0, "username": 0, "wallet": 0, "phone": 0}
    for finding in findings:
        etype = str(getattr(finding, "etype", "") or "").lower()
        value = str(getattr(finding, "value", "") or "").strip()
        confidence = str(getattr(finding, "confidence", "medium") or "medium").lower()
        if not value or confidence == "low" or len(steps) >= MAX_PIVOTS_PER_RESULT:
            continue
        if etype == "email" and counts["email"] < 2:
            try:
                email = normalize_email(value)
            except ValueError:
                continue
            counts["email"] += 1
            add("email", email, "email pivot", 95)
            try:
                domain = normalize_domain(email.rsplit("@", 1)[1])
                if counts["domain"] < 2:
                    counts["domain"] += 1
                    add("domain", domain, "domain from email", 80)
            except ValueError:
                pass
        elif etype == "domain" and counts["domain"] < 2:
            counts["domain"] += 1
            add("domain", value, "domain pivot", 85)
        elif etype in {"ip", "ipv6"} and counts["ip"] < 2:
            counts["ip"] += 1
            add("ip", value, "IP pivot", 85)
        elif etype in {"username", "handle"} and counts["username"] < 2:
            counts["username"] += 1
            add("github", value, "username pivot", 80)
            add("telegram", value, "username pivot", 70)
        elif etype == "wallet" and counts["wallet"] < 1:
            counts["wallet"] += 1
            add("crypto", value, "wallet pivot", 85)
        elif etype == "phone" and counts["phone"] < 1:
            counts["phone"] += 1
            add("phone", value, "phone pivot", 85)
    return steps


def validate_ai_suggestion(
    module: str,
    target: str,
    *,
    allowed_modules: set[str],
    evidence_text: str,
) -> tuple[str, str] | None:
    """Validate an AI-suggested step; returns (module, normalized target) or None."""
    mod = strip_ansi(module).strip().lower()
    if mod not in allowed_modules:
        return None
    raw_target = strip_ansi(target).strip()
    if not raw_target or len(raw_target) > 300:
        return None
    normalized = valid_target_for(mod, raw_target)
    if mod == "dorks":
        normalized = raw_target
    if not normalized:
        return None
    probe = normalized.lstrip("@").lower()
    haystack = evidence_text.lower()
    if len(probe) < 2 or probe not in haystack:
        return None
    return mod, normalized


def collect_seed_form(
    ask: Callable[[str], str | None],
    *,
    print_fn: Callable[[str], None] | None = None,
) -> list[str]:
    """Interactive seed form used by the CLI/TUI runway entry."""
    fields = [
        ("Full name or keyword (optional)", "keyword"),
        ("Username / handle, e.g. @alice (optional)", "username"),
        ("Email address (optional)", "email"),
        ("Domain, e.g. example.com (optional)", "domain"),
        ("IP address (optional)", "ip"),
        ("URL (optional)", "url"),
        ("Phone in +international format (optional)", "phone"),
        ("Crypto wallet address (optional)", "wallet"),
        ("Local file path (optional)", "file"),
        ("Coordinates lat,lon / ICAO24 / MMSI (optional)", "geoint"),
    ]
    seeds: list[str] = []
    for label, kind in fields:
        if print_fn:
            print_fn(label)
        value = ask(label)
        if value is None:
            continue
        text = strip_ansi(value).strip()
        if not text:
            continue
        if kind == "username" and not text.startswith("@"):
            text = "@" + text
        if kind == "file":
            text = str(Path(text).expanduser())
        seeds.append(text)
    return seeds


__all__ = [
    "RunwayStep",
    "classify_seed",
    "valid_target_for",
    "initial_steps",
    "pivot_steps_for",
    "validate_ai_suggestion",
    "collect_seed_form",
]
