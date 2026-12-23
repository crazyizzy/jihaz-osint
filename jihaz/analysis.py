"""Deterministic, offline evidence analysis for JIHĀZ cases.

The analyst turns stored entities and module result findings into detective-style
hypotheses, cross-source corroboration, evidence gaps and ranked candidate next
steps.  It performs no network or filesystem writes and uses only the standard
library plus :mod:`jihaz.util`/conventions from :mod:`jihaz.runway`.

Design rules (kept deliberately explicit so results are reproducible):

* Values are grouped by a *family* (handle, email, domain, ip, ...) and compared
  case-insensitively.  Aliases such as ``username``/``handle`` or
  ``host``/``subdomain`` are merged before scoring.
* Source classes matter: direct/authoritative sources are "strong"; breach data
  is capped at medium; self-reported profile data, aggregators and other
  unverified sources are capped at low; "target validation" and seed echoes are
  not independent evidence at all.
* High confidence requires two or more independent sources and at least one
  strong source.  A single strong source yields medium.  Self-reported or
  unverified-only evidence yields low.  Local-part/handle/name matches are
  recorded as supporting notes only and never raise confidence.
* Candidate steps are grounded in observed values, values derived from them
  (email -> domain) or deterministic variants of a full name.  Nothing is
  guessed.  Modules must be in :data:`ALLOWED_MODULES`.
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import util
from .runway import IMAGE_EXTENSIONS, classify_seed

ALLOWED_MODULES = frozenset({
    "username", "email", "headers", "phone", "github", "telegram", "roblox",
    "domain", "ip", "webarchive", "darkweb", "crypto", "geoint", "filemeta",
    "image", "dorks", "search",
})
SECTION_NAMES = (
    "EVIDENCE SUMMARY",
    "IDENTITY CANDIDATES",
    "EMAIL CANDIDATES",
    "CORROBORATION",
    "GAPS & NEXT CHECKS",
    "SOURCE MIX",
)
CONFIDENCE_ORDER = {"high": 3, "medium": 2, "low": 1}
MAX_LINE = 130
MAX_SOURCES_SHOWN = 3

_PHONE_RE = re.compile(r"^\+\d{7,15}$")
_ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_BTC_RE = re.compile(
    r"^(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$"
)
_WALLET_RE = re.compile(f"(?:{_ETH_RE.pattern})|(?:{_BTC_RE.pattern})")
_COORD_RE = re.compile(r"^-?\d{1,3}\.\d+\s*,\s*-?\d{1,3}\.\d+$")
_FULL_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z'’.-]*(?: [A-Za-z][A-Za-z'’.-]*)+$")
_HANDLE_LIKE_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")

# Source classification.  Checked in this order; substrings are matched against
# the lower-cased, single-line source attribution only (never the detail text,
# which often contains words like "profile" for authoritative API findings).
_ECHO_SOURCES = ("target validation", "dorks generator", "dorks")
_SELF_REPORTED_SOURCES = (
    "profile", "self-reported", "self reported", "claimed", "bio",
    "pushevent", "push event", "user-supplied", "operator-supplied",
)
_UNVERIFIED_SOURCES = (
    "xposedornot", "maigret", "unverified", "aggregator", "dehashed",
    "leakcheck", "snusbase", "ahmia", "duckduckgo", "bing", "search engine",
    "url pattern",
)
_BREACH_SOURCES = ("hibp", "breach")
_UNKNOWN_SOURCES = frozenset({
    "", "unknown", "none", "n/a", "unspecified", "other", "module result",
})
_CLASS_LABEL = {
    "strong": "strong",
    "breach": "breach/aggregator",
    "self_reported": "self-reported",
    "unverified": "unverified",
    "echo": "target echo",
    "unknown": "unknown provenance",
}
_CLASS_WEIGHT_NOTE = {
    "strong": "direct/authoritative source",
    "breach": "breach data; may be aggregated or stale, medium weight",
    "self_reported": "self-reported profile data, low weight",
    "unverified": "third-party/unverified data, low weight",
    "echo": "target echo, not independent evidence",
    "unknown": "unknown provenance, low weight",
}
_CLASS_ORDER = {
    "strong": 0, "breach": 1, "self_reported": 2, "unverified": 3,
    "echo": 4, "unknown": 5,
}

# Candidate priorities (higher is proposed first).  Full-name handle variants
# are deliberately low: they are guesses about naming convention, not evidence.
P_EMAIL = 100
P_EMAIL_DOMAIN = 92
P_EMAIL_SEARCH = 72
P_EMAIL_DORKS = 64
P_HANDLE_USERNAME = 96
P_HANDLE_GITHUB = 90
P_HANDLE_TELEGRAM = 86
P_HANDLE_ROBLOX = 80
P_HANDLE_SEARCH = 74
P_DOMAIN = 96
P_WEBARCHIVE = 84
P_DOMAIN_SEARCH = 70
P_DOMAIN_DORKS = 62
P_DOMAIN_DARKWEB = 34
P_NAME_SEARCH = 70
P_NAME_DORKS = 56
P_IP = 96
P_PHONE = 96
P_PHONE_SEARCH = 66
P_WALLET = 96
P_GEOINT = 96
P_ONION_DARKWEB = 88
P_FILEMETA = 80
P_HEADERS = 84
P_IMAGE = 82
P_LOCATION_SEARCH = 58
P_SEED_KEYWORD_SEARCH = 62
P_SEED_KEYWORD_DORKS = 54
P_VARIANT_USERNAME = 30
P_VARIANT_SEARCH = 24


# -- small, safe value helpers -------------------------------------------------
def _single_line(value: Any, maxlen: int = 300) -> str:
    """Return a single-line, markup-free string of at most ``maxlen`` chars."""
    text = util.strip_ansi("" if value is None else str(value))
    text = re.sub(r"<[^>]{0,200}>", " ", text)
    text = text.replace("<", " ").replace(">", " ")
    text = re.sub(r"\s+", " ", text).strip()
    return util.truncate(text, maxlen)


def _fit(line: Any, maxlen: int = MAX_LINE) -> str:
    """Make one section line: single line, no markup, short enough to read."""
    return _single_line(line, maxlen)


def _get(obj: Any, *names: str, default: Any = "") -> Any:
    """Read the first present field from a mapping or an attribute object."""
    if isinstance(obj, Mapping):
        for name in names:
            if name in obj and obj[name] is not None:
                return obj[name]
        return default
    for name in names:
        value = getattr(obj, name, None)
        if value is not None:
            return value
    return default


def _iter_items(value: Any) -> list[Any]:
    """Treat a collection as items, or wrap a single object as one item."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, (str, bytes)):
        return [value]
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, Iterable):
        return list(value)
    return [value]


def _iter_field(value: Any) -> list[Any]:
    """Like :func:`_iter_items`, but a mapping means a keyed collection."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        return list(value.values())
    if isinstance(value, (str, bytes)):
        return [value]
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, Iterable):
        return list(value)
    return [value]


def _normalize_etype(value: Any) -> str:
    etype = _single_line(value, 40).lower()
    return etype or "other"


def _normalize_confidence(value: Any) -> str:
    confidence = _single_line(value, 20).lower()
    return confidence if confidence in CONFIDENCE_ORDER else "medium"


def _family(etype: str) -> str:
    """Map entity-type aliases to one comparison family."""
    etype = (etype or "").lower()
    if etype in {"username", "handle"}:
        return "handle"
    if etype in {"domain", "host", "subdomain"}:
        return "domain"
    if etype in {"ip", "ipv6"}:
        return "ip"
    return etype or "other"


def _canonical_value(etype: str, value: Any) -> str:
    """Normalise a value according to its entity type, never raising."""
    raw = _single_line(value, 500)
    if not raw or raw.lower() in {"none", "null"}:
        return ""
    try:
        if etype == "email":
            return util.normalize_email(raw)
        if etype in {"domain", "host", "subdomain"}:
            return util.normalize_domain(raw)
        if etype in {"username", "handle"}:
            return util.normalize_username(raw)
        if etype in {"ip", "ipv6"}:
            return str(util.parse_ip(raw))
    except ValueError:
        return raw
    return raw


def _kind_for(etype: str, value: str = "") -> str | None:
    """Map an entity type to a hypothesis kind, or None when not a candidate."""
    etype = (etype or "").lower()
    if etype in {"person", "org"}:
        return "identity"
    if etype == "profile":
        return "url" if value.lower().startswith(("http://", "https://")) else "identity"
    if etype in {"username", "handle"}:
        return "handle"
    if etype == "email":
        return "email"
    if etype in {"domain", "host", "subdomain"}:
        return "domain"
    if etype in {
        "ip", "ipv6", "asn", "cidr", "wallet", "phone", "onion", "cert",
        "port", "service",
    }:
        return "infra"
    if etype == "url":
        return "url"
    if etype in {"coordinate", "location", "aircraft", "vessel"}:
        return "geo"
    return None


# -- source classification and confidence -------------------------------------
def _source_class(source: Any) -> str:
    """Classify a source attribution into strong/breach/self_reported/..."""
    text = _single_line(source, 160).lower()
    if text in _UNKNOWN_SOURCES:
        return "unknown"
    if text == "seed" or any(pattern in text for pattern in _ECHO_SOURCES):
        return "echo"
    if any(pattern in text for pattern in _SELF_REPORTED_SOURCES):
        return "self_reported"
    if any(pattern in text for pattern in _UNVERIFIED_SOURCES):
        return "unverified"
    if any(pattern in text for pattern in _BREACH_SOURCES):
        return "breach"
    return "strong"


def _collect_sources(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Group records by source (case-insensitive); keep the strongest declared level."""
    sources: dict[str, dict[str, Any]] = {}
    for record in records:
        display = record["source"] or "unknown"
        key = display.casefold()
        level = CONFIDENCE_ORDER.get(record["confidence"], CONFIDENCE_ORDER["medium"])
        entry = sources.get(key)
        if entry is None:
            sources[key] = {
                "name": display,
                "class": _source_class(display),
                "confidence": record["confidence"],
                "level": level,
                "count": 1,
            }
        else:
            entry["count"] += 1
            if level > entry["level"]:
                entry["confidence"] = record["confidence"]
                entry["level"] = level
    return sources


def _independent(sources: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [info for info in sources.values() if info["class"] not in {"echo", "unknown"}]


def _aggregate_confidence(sources: dict[str, dict[str, Any]]) -> str:
    """Apply the documented corroboration rules to one value's sources."""
    independent = _independent(sources)
    strong = [
        info for info in independent
        if info["class"] == "strong" and info["confidence"] in {"high", "medium"}
    ]
    breach = [info for info in independent if info["class"] == "breach"]
    if len(independent) >= 2 and strong:
        return "high"
    if len(independent) >= 2 and breach:
        return "medium"
    if len(independent) >= 2:
        return "low"
    if len(independent) == 1:
        if strong:
            return "medium"
        if breach and breach[0]["confidence"] in {"high", "medium"}:
            return "medium"
    return "low"


def _source_tag(info: dict[str, Any]) -> str:
    label = _CLASS_LABEL.get(info["class"], info["class"])
    if info["class"] == "strong" and info["confidence"] == "low":
        return "strong/low-confidence"
    return label


def _ordered_sources(sources: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        sources.values(),
        key=lambda info: (_CLASS_ORDER.get(info["class"], 9), info["name"].casefold()),
    )


def _describe_sources(
    sources: dict[str, dict[str, Any]], limit: int = MAX_SOURCES_SHOWN
) -> str:
    ordered = _ordered_sources(sources)
    parts = [
        f"{_single_line(info['name'], 45)} [{_source_tag(info)}]"
        for info in ordered[:limit]
    ]
    if len(ordered) > limit:
        parts.append(f"+{len(ordered) - limit} more")
    return ", ".join(parts)


def _confidence_reason(
    sources: dict[str, dict[str, Any]], confidence: str, support_note: str = ""
) -> str:
    independent = _independent(sources)
    independent_map = {info["name"].casefold(): info for info in independent}
    described = _describe_sources(independent_map) or "none"
    strong = [
        info for info in independent
        if info["class"] == "strong" and info["confidence"] in {"high", "medium"}
    ]
    breach = [info for info in independent if info["class"] == "breach"]
    if confidence == "high":
        reason = (
            f"Corroborated by {len(independent)} independent sources: {described}."
        )
    elif confidence == "medium":
        if len(independent) == 1 and strong:
            reason = f"Single strong source: {described}."
        elif breach:
            reason = (
                f"Breach/aggregator data only ({len(independent)} independent source(s)): "
                f"{described}; treat as unverified."
            )
        else:
            reason = f"Supported by {len(independent)} independent sources: {described}."
    else:
        if not independent:
            reason = (
                "No independent source; only target-validation echo or unknown provenance."
            )
        elif any(info["class"] == "strong" for info in independent):
            reason = (
                f"Low-confidence/heuristic source(s) only: {described}; treat as a lead."
            )
        else:
            reason = (
                f"Only self-reported or unverified sources: {described}; "
                "treat as an unverified lead."
            )
    if support_note:
        reason += " " + support_note
    return _single_line(reason, 400)


# -- entity/result/seed normalisation -----------------------------------------
def _normalize_entity(item: Any, default_source: str = "") -> dict[str, Any] | None:
    """Return one normalised entity record, or None when it has no usable value."""
    etype = _normalize_etype(_get(item, "etype", "type", default="other"))
    value = _canonical_value(etype, _get(item, "value", "val", "entity", default=""))
    if not value:
        return None
    source = _single_line(_get(item, "source", "src", default=""), 120)
    if not source:
        source = _single_line(default_source, 120) or "unknown"
    detail = _single_line(_get(item, "detail", default=""), 240)
    ts = _single_line(_get(item, "ts", "timestamp", default=""), 40)
    record = {
        "etype": etype,
        "value": value,
        "source": source,
        "confidence": _normalize_confidence(_get(item, "confidence", "conf", default="medium")),
        "detail": detail,
    }
    if ts:
        record["ts"] = ts
    return record


def _dedupe_entities(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for record in records:
        key = (
            record["etype"],
            record["value"].casefold(),
            record["source"].casefold(),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(record)
    return out


def _normalize_results(results: Any) -> list[dict[str, Any]]:
    """Normalise ModuleResult objects/dicts, including nested findings."""
    out: list[dict[str, Any]] = []
    for item in _iter_items(results):
        if item is None:
            continue
        key = _single_line(_get(item, "key", "module", default=""), 40).lower()
        title = _single_line(_get(item, "title", "name", default=""), 120)
        target = _single_line(_get(item, "target", default=""), 300)
        status = _single_line(_get(item, "status", default=""), 20).lower()
        errors = [
            _single_line(error, 240)
            for error in _iter_field(_get(item, "errors", default=[]))
            if _single_line(error, 240)
        ]
        findings_raw = _get(item, "findings", "entities", default=[])
        default_source = key or title or "module result"
        findings: list[dict[str, Any]] = []
        for finding in _iter_field(findings_raw):
            record = _normalize_entity(finding, default_source=default_source)
            if record:
                findings.append(record)
        out.append({
            "key": key,
            "title": title,
            "target": target,
            "status": status or "unknown",
            "errors": errors,
            "findings": findings,
        })
    return out


def _normalize_seeds(seeds: Any) -> list[dict[str, str]]:
    """Classify raw seed strings via :func:`jihaz.runway.classify_seed`."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in _iter_items(seeds):
        if raw is None:
            continue
        text = _single_line(raw, 300)
        if not text or text.casefold() in seen:
            continue
        seen.add(text.casefold())
        try:
            kind, value = classify_seed(text)
        except Exception:  # noqa: BLE001 - malformed seeds must never abort analysis
            continue
        if not kind or not value:
            continue
        out.append({"raw": text, "kind": str(kind), "value": str(value)})
        if len(out) >= 50:
            break
    return out


# -- name/handle helpers -------------------------------------------------------
def _name_parts(value: Any) -> tuple[str, str, list[str]] | None:
    """Return (first, last, deterministic handle variants) for a full name.

    Only alphabetic tokens are used; the first and last tokens are combined in
    four common conventions (``first.last``, ``firstlast``, ``first_last``,
    ``f.last``).  This is a convention guess, never evidence.
    """
    text = _single_line(value, 200)
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    tokens: list[str] = []
    for token in text.split():
        letters = re.sub(r"[^A-Za-z]", "", token)
        if letters:
            tokens.append(letters)
    if len(tokens) < 2:
        return None
    first = tokens[0].lower()
    last = tokens[-1].lower()
    variants = [
        f"{first}.{last}",
        f"{first}{last}",
        f"{first}_{last}",
        f"{first[0]}.{last}",
    ]
    unique: list[str] = []
    for variant in variants:
        if variant not in unique and len(variant) <= 64:
            unique.append(variant)
    if not unique:
        return None
    return first, last, unique


def _looks_like_full_name(value: Any) -> bool:
    return bool(_FULL_NAME_RE.fullmatch(_single_line(value, 200)))


def _looks_like_handle(value: Any) -> bool:
    text = _single_line(value, 100)
    return bool(_HANDLE_LIKE_RE.fullmatch(text)) and not text.isdigit()


def _name_index(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Person names with usable confidence, for supporting-only matches."""
    entries: dict[str, dict[str, Any]] = {}
    for record in records:
        if _family(record["etype"]) != "person":
            continue
        if record["confidence"] not in {"high", "medium"}:
            continue
        if _source_class(record["source"]) in {"echo", "unknown"}:
            continue
        parts = _name_parts(record["value"])
        if parts is None:
            continue
        first, last, variants = parts
        key = record["value"].casefold()
        if key in entries:
            continue
        entries[key] = {
            "display": record["value"],
            "first": first,
            "last": last,
            "variants": set(variants),
            "tokens": {first, last},
        }
    return list(entries.values())


def _matches_name(value_key: str, names: list[dict[str, Any]]) -> bool:
    for name in names:
        if value_key in name["variants"] or value_key in name["tokens"]:
            return True
    return False


def _support_note(
    kind: str,
    value: str,
    *,
    handles: set[str],
    email_locals: set[str],
    names: list[dict[str, Any]],
) -> str:
    """Return a supporting-only note; it never changes the confidence score."""
    if kind == "email":
        local = value.rsplit("@", 1)[0].casefold() if "@" in value else value.casefold()
        if local in handles:
            return (
                f"Local part '{_single_line(local, 40)}' matches an observed handle "
                "(supporting evidence only, not proof)."
            )
        if _matches_name(local, names):
            return (
                f"Local part '{_single_line(local, 40)}' matches an observed name "
                "(supporting evidence only, not proof)."
            )
        return ""
    if kind == "handle":
        key = value.casefold()
        if key in email_locals:
            return (
                "Matches an observed email local part (supporting evidence only, not proof)."
            )
        if _matches_name(key, names):
            return (
                "Matches an observed name or name-derived handle pattern "
                "(supporting evidence only, not proof)."
            )
        return ""
    if kind == "identity":
        key = value.casefold()
        parts = _name_parts(value)
        variants = set(parts[2]) if parts else set()
        tokens = {parts[0], parts[1]} if parts else set()
        probes = variants | tokens
        if key in handles or key in email_locals:
            return (
                "Name matches an observed handle/email local part "
                "(supporting evidence only, not proof)."
            )
        if probes & (handles | email_locals):
            return (
                "Name shares a deterministic handle/email local-part variant "
                "(supporting evidence only, not proof)."
            )
        return ""
    return ""


# -- candidate-step validation -------------------------------------------------
def _is_existing_file(text: str) -> bool:
    try:
        return Path(text).expanduser().is_file()
    except OSError:
        return False


def _valid_image_url(value: Any) -> str | None:
    text = _single_line(value, 500)
    if not text:
        return None
    try:
        url = util.validate_http_url(text)
    except ValueError:
        return None
    path = urlsplit(url).path.lower()
    return url if any(path.endswith(ext) for ext in IMAGE_EXTENSIONS) else None


def _normalize_target(module: str, target: Any) -> str | None:
    """Validate/normalise a candidate target for ``module``; None when invalid."""
    module = str(module or "").strip().lower()
    if module not in ALLOWED_MODULES:
        return None
    text = _single_line(target, 500)
    if not text or len(text) > 300:
        return None
    try:
        if module == "email":
            return util.normalize_email(text)
        if module in {"domain", "webarchive"}:
            return util.normalize_domain(text)
        if module in {"username", "github", "telegram", "roblox"}:
            return util.normalize_username(text)
        if module == "ip":
            return str(util.parse_ip(text))
    except ValueError:
        return None
    if module == "phone":
        return text if _PHONE_RE.fullmatch(text) else None
    if module == "crypto":
        return text if _WALLET_RE.fullmatch(text) else None
    if module == "filemeta":
        return text if _is_existing_file(text) else None
    if module == "image":
        return _valid_image_url(text)
    if module == "geoint":
        if (
            _COORD_RE.fullmatch(text)
            or re.fullmatch(r"[0-9A-Fa-f]{6}", text)
            or re.fullmatch(r"\d{9}", text)
        ):
            return text
        return None
    if module == "headers":
        # Header text (contains a field colon) or an existing .eml file path.
        if _is_existing_file(text):
            return text
        if "/" in text or "\\" in text or text.lower().endswith(".eml"):
            return None
        return text if (":" in text and len(text) <= 300) else None
    if module in {"search", "dorks", "darkweb"}:
        return text if len(text) >= 2 else None
    return None


def _target_key(target: str) -> str:
    """Case-insensitive target key used for coverage and dedupe."""
    return target.strip().lower().lstrip("@")


def _coverage_key(module: str, target: str) -> tuple[str, str]:
    return str(module or "").strip().lower(), _target_key(target)


def _coerce_limit(value: Any, default: int = 12) -> int:
    if value is None:
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(0, number)


# -- main entry point ----------------------------------------------------------
def analyze_evidence(
    entities: Any,
    results: Any,
    *,
    seeds: Any = None,
    max_candidates: int = 12,
) -> dict[str, Any]:
    """Analyse case evidence and propose grounded next steps.

    Args:
        entities: Iterable of entity rows (``etype``/``val``/``src``/``ts`` or
            Mapping keys) or Finding-like objects (``etype``/``value``/``source``).
        results: Iterable of ModuleResult objects or compatible dicts.  Only
            ``findings``, ``key``/``target``/``status``/``errors`` are used.
        seeds: Optional raw seed strings (classified like the runway does).
        max_candidates: Maximum number of candidate steps to return.

    Returns:
        A dict with ``sections`` (six plain-text sections), ``hypotheses``,
        ``candidate_steps``, ``gaps``, ``entity_counts`` and extra convenience
        keys (``emails``, ``handles``, ``domains``, ``source_counts``,
        ``seeds``).  Empty/malformed input yields empty lists/dicts and the six
        section keys with empty line lists.
    """
    limit = _coerce_limit(max_candidates)
    supplied_records: list[dict[str, Any]] = []
    for item in _iter_items(entities):
        record = _normalize_entity(item)
        if record:
            supplied_records.append(record)
    result_records = _normalize_results(results)
    result_findings: list[dict[str, Any]] = []
    for result in result_records:
        result_findings.extend(result["findings"])
    records = _dedupe_entities(supplied_records + result_findings)
    seed_items = _normalize_seeds(seeds)
    has_results = any(
        result["key"] or result["title"] or result["target"]
        or result["errors"] or result["findings"]
        for result in result_records
    )
    if not records and not has_results and not seed_items:
        return _empty_result()

    # -- grouping and supporting context -------------------------------------
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        family = _family(record["etype"])
        key = record["value"].casefold()
        group = groups.get((family, key))
        if group is None:
            group = {
                "family": family,
                "key": key,
                "value": record["value"],
                "records": [],
            }
            groups[(family, key)] = group
        group["records"].append(record)
    evidence_groups = list(groups.values())

    all_handles = {
        group["value"].casefold() for group in evidence_groups if group["family"] == "handle"
    }
    all_email_locals: set[str] = set()
    for group in evidence_groups:
        if group["family"] == "email":
            all_email_locals.add(group["key"].split("@", 1)[0])
    names_index = _name_index(records)
    sources_all = _collect_sources(records)

    # -- hypotheses -----------------------------------------------------------
    hypotheses: list[dict[str, Any]] = []
    for group in evidence_groups:
        kind = _kind_for(group["records"][0]["etype"], group["value"])
        group["kind"] = kind
        group_sources = _collect_sources(group["records"])
        group["sources"] = group_sources
        group["confidence"] = _aggregate_confidence(group_sources)
        group["independent_count"] = len(_independent(group_sources))
        group["has_strong_evidence"] = any(
            info["class"] == "strong" and info["confidence"] in {"high", "medium"}
            for info in _independent(group_sources)
        )
        if kind is None:
            continue
        support = _support_note(
            kind,
            group["value"],
            handles=all_handles,
            email_locals=all_email_locals,
            names=names_index,
        )
        hypothesis = {
            "kind": kind,
            "value": group["value"],
            "confidence": group["confidence"],
            "reason": _confidence_reason(group_sources, group["confidence"], support),
            "sources": sorted(
                {info["name"] for info in group_sources.values()},
                key=str.casefold,
            ),
            "entities": [dict(record) for record in group["records"]],
            "source_count": len(group_sources),
            "entity_count": len(group["records"]),
        }
        hypotheses.append(hypothesis)
    hypotheses.sort(
        key=lambda item: (
            -CONFIDENCE_ORDER.get(item["confidence"], 0),
            item["kind"],
            item["value"].casefold(),
        )
    )

    # -- candidate steps ------------------------------------------------------
    coverage: set[tuple[str, str]] = set()
    for result in result_records:
        if result["key"] and result["target"]:
            coverage.add(_coverage_key(result["key"], result["target"]))
        elif result["key"]:
            for finding in result["findings"]:
                coverage.add(_coverage_key(result["key"], finding["value"]))
    steps_by_key: dict[tuple[str, str], dict[str, Any]] = {}

    def add_step(module: str, target: Any, reason: str, priority: int) -> None:
        if module not in ALLOWED_MODULES:
            return
        normalized = _normalize_target(module, target)
        if not normalized:
            return
        key = (module, _target_key(normalized))
        if key in coverage:
            return
        clean_reason = _single_line(reason, 160)
        existing = steps_by_key.get(key)
        if existing is None:
            steps_by_key[key] = {
                "module": module,
                "target": normalized,
                "reason": clean_reason,
                "priority": int(priority),
            }
        elif priority > existing["priority"]:
            existing["priority"] = int(priority)
            existing["reason"] = clean_reason

    def email_steps(email: str, why: str) -> None:
        add_step("email", email, f"{why}: verify mailbox and breach exposure", P_EMAIL)
        domain = email.rsplit("@", 1)[1] if "@" in email else ""
        if domain:
            add_step(
                "domain", domain,
                f"domain of {why}: DNS/RDAP/CT and registration checks",
                P_EMAIL_DOMAIN,
            )
        add_step("search", email, f"{why}: search the address", P_EMAIL_SEARCH)
        add_step("dorks", email, f"{why}: dork the address", P_EMAIL_DORKS)

    def handle_steps(handle: str, why: str, *, direct: bool = True) -> None:
        if direct:
            add_step("username", handle, f"{why}: enumerate accounts", P_HANDLE_USERNAME)
            add_step("github", handle, f"{why}: check GitHub account", P_HANDLE_GITHUB)
            add_step("telegram", handle, f"{why}: check Telegram", P_HANDLE_TELEGRAM)
            add_step("roblox", handle, f"{why}: check Roblox account", P_HANDLE_ROBLOX)
        else:
            add_step("username", handle, f"{why}: enumerate accounts", 60)
        add_step("search", handle, f"{why}: search the handle", P_HANDLE_SEARCH if direct else 55)

    def domain_steps(domain: str, why: str) -> None:
        add_step(
            "domain", domain, f"{why}: DNS/RDAP/CT and registration checks", P_DOMAIN
        )
        add_step("webarchive", domain, f"{why}: check archived snapshots", P_WEBARCHIVE)
        add_step("search", domain, f"{why}: search the domain", P_DOMAIN_SEARCH)
        add_step("dorks", domain, f"{why}: dork the domain", P_DOMAIN_DORKS)
        add_step("darkweb", domain, f"{why}: check dark-web mentions", P_DOMAIN_DARKWEB)

    def name_steps(name: str, why: str, *, variants: bool) -> None:
        add_step("search", name, f"{why}: search the name", P_NAME_SEARCH)
        add_step("dorks", name, f"{why}: dork the name", P_NAME_DORKS)
        if not variants or not _looks_like_full_name(name):
            return
        parts = _name_parts(name)
        if parts is None:
            return
        for variant in parts[2]:
            add_step(
                "username", variant,
                f"deterministic handle variant of name '{_single_line(name, 60)}'",
                P_VARIANT_USERNAME,
            )
            add_step(
                "search", variant,
                f"search deterministic handle variant of name '{_single_line(name, 50)}'",
                P_VARIANT_SEARCH,
            )

    def file_steps(path: str, why: str) -> None:
        if path.lower().endswith(".eml"):
            add_step("headers", path, f"{why}: parse email headers", P_HEADERS)
        add_step("filemeta", path, f"{why}: extract file metadata", P_FILEMETA)

    def localized_steps(group: dict[str, Any]) -> None:
        family = group["family"]
        value = group["value"]
        count = len({info["name"].casefold() for info in group["sources"].values()})
        why = (
            f"{family} observed in {count} sources"
            if count > 1
            else f"{family} observed via {group['records'][0]['source']}"
        )
        why = _single_line(why, 120)
        if family == "email":
            email_steps(value, why)
        elif family == "handle":
            handle_steps(value, why)
        elif family == "domain":
            domain_steps(value, why)
        elif family == "person":
            name_steps(value, why, variants=True)
        elif family == "org":
            name_steps(value, why, variants=False)
        elif family == "ip":
            add_step("ip", value, f"{why}: geolocation/ASN/reputation checks", P_IP)
        elif family == "phone":
            add_step("phone", value, f"{why}: carrier/region checks", P_PHONE)
            add_step("search", value, f"{why}: search the phone number", P_PHONE_SEARCH)
        elif family == "wallet":
            add_step("crypto", value, f"{why}: inspect the public ledger", P_WALLET)
        elif family == "onion":
            add_step("darkweb", value, f"{why}: check Tor-gated/public indexes", P_ONION_DARKWEB)
        elif family == "url":
            add_step("image", value, f"{why}: analyse the image URL", P_IMAGE)
        elif family == "file":
            file_steps(value, why)
        elif family in {"coordinate", "aircraft", "vessel"}:
            add_step("geoint", value, f"{why}: geographic lookup", P_GEOINT)
        elif family == "location":
            add_step("search", value, f"{why}: search the location", P_LOCATION_SEARCH)

    for group in evidence_groups:
        localized_steps(group)

    for seed in seed_items:
        kind = seed["kind"]
        value = seed["value"]
        why = f"seed classified as {kind}"
        if kind == "email":
            email_steps(value, why)
        elif kind == "domain":
            domain_steps(value, why)
        elif kind == "username":
            handle_steps(value, why)
        elif kind == "ip":
            add_step("ip", value, f"{why}: geolocation/ASN/reputation checks", P_IP)
        elif kind == "phone":
            add_step("phone", value, f"{why}: carrier/region checks", P_PHONE)
            add_step("search", value, f"{why}: search the phone number", P_PHONE_SEARCH)
        elif kind == "wallet":
            add_step("crypto", value, f"{why}: inspect the public ledger", P_WALLET)
        elif kind == "file":
            file_steps(value, why)
        elif kind == "geoint":
            add_step("geoint", value, f"{why}: geographic lookup", P_GEOINT)
        elif kind == "url":
            try:
                host = urlsplit(value).hostname or ""
            except ValueError:
                host = ""
            if host:
                try:
                    domain_steps(util.normalize_domain(host), "host derived from seed URL")
                except ValueError:
                    try:
                        add_step(
                            "ip", str(util.parse_ip(host)),
                            f"{why}: host derived from seed URL", P_IP,
                        )
                    except ValueError:
                        pass
            add_step("image", value, f"{why}: URL looks like an image", P_IMAGE)
        elif kind == "keyword":
            if _looks_like_full_name(value):
                name_steps(value, "full-name seed", variants=True)
            elif _looks_like_handle(value):
                handle_steps(value, "handle-like seed keyword", direct=False)
            else:
                add_step(
                    "search", value, f"{why}: search the keyword", P_SEED_KEYWORD_SEARCH
                )
                add_step(
                    "dorks", value, f"{why}: dork the keyword", P_SEED_KEYWORD_DORKS
                )

    candidate_steps = sorted(
        steps_by_key.values(),
        key=lambda step: (
            -step["priority"],
            step["module"],
            step["target"].casefold(),
        ),
    )[:limit]

    # -- gaps -----------------------------------------------------------------
    email_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "email"},
        key=str.casefold,
    )
    handle_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "handle"},
        key=str.casefold,
    )
    observed_domains = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "domain"},
        key=str.casefold,
    )
    email_domains = sorted(
        {
            group["value"].rsplit("@", 1)[1]
            for group in evidence_groups
            if group["family"] == "email" and "@" in group["value"]
        },
        key=str.casefold,
    )
    ip_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "ip"},
        key=str.casefold,
    )
    person_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "person"},
        key=str.casefold,
    )
    org_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "org"},
        key=str.casefold,
    )
    phone_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "phone"},
        key=str.casefold,
    )
    wallet_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "wallet"},
        key=str.casefold,
    )
    geo_values = sorted(
        {
            group["value"]
            for group in evidence_groups
            if group["family"] in {"coordinate", "aircraft", "vessel"}
        },
        key=str.casefold,
    )
    file_values = sorted(
        {group["value"] for group in evidence_groups if group["family"] == "file"},
        key=str.casefold,
    )
    corroborated_groups = [
        group for group in evidence_groups if group["independent_count"] >= 2
    ]
    weak_only_groups = [
        group for group in evidence_groups
        if group["confidence"] == "low" and group["independent_count"] >= 1
    ]
    echo_only_groups = [
        group for group in evidence_groups if group["independent_count"] == 0
    ]

    def covered(module: str, target: str) -> bool:
        return _coverage_key(module, target) in coverage

    gaps: list[str] = []

    def add_gap(text: str) -> None:
        line = _fit(text)
        if line and line not in gaps:
            gaps.append(line)

    if not records:
        add_gap("No entity evidence collected yet; run the suggested candidate steps to populate the case.")
    else:
        if not email_values:
            add_gap(
                "No email address observed; email exposure and email-domain pivots cannot be tested."
            )
        if not handle_values:
            add_gap(
                "No handle/username observed; cross-platform account discovery is limited."
            )
        if not person_values and not org_values:
            add_gap(
                "No person or organisation name observed; identity attribution relies on identifiers."
            )
        if not observed_domains and not email_domains and not ip_values:
            add_gap(
                "No domain or IP infrastructure observed; ownership and hosting cannot be assessed."
            )
        elif not ip_values:
            add_gap("No IP address observed; host infrastructure has not been mapped.")
        if not corroborated_groups:
            add_gap(
                "No value is corroborated by two or more independent sources; "
                "hypotheses remain single-source."
            )
        if weak_only_groups:
            samples = ", ".join(
                _single_line(group["value"], 40) for group in sorted(
                    weak_only_groups,
                    key=lambda group: (group["family"], group["key"]),
                )[:3]
            )
            add_gap(
                f"{len(weak_only_groups)} value(s) rest only on self-reported, unverified "
                f"or low-confidence sources (e.g. {samples}); treat them as leads."
            )
        if echo_only_groups:
            samples = ", ".join(
                _single_line(group["value"], 40) for group in sorted(
                    echo_only_groups,
                    key=lambda group: (group["family"], group["key"]),
                )[:3]
            )
            add_gap(
                f"{len(echo_only_groups)} value(s) are supported only by target-validation "
                f"echo or unknown provenance (e.g. {samples}); not independent evidence."
            )
        for email in email_values[:2]:
            if not covered("email", email):
                add_gap(
                    f"No email-module result is present for '{_single_line(email, 80)}'."
                )
        for domain in email_domains[:2]:
            if not covered("domain", domain):
                add_gap(
                    f"No domain-module result is present for email domain "
                    f"'{_single_line(domain, 80)}'."
                )
        for handle in handle_values[:2]:
            if not any(
                covered(module, handle)
                for module in ("username", "github", "telegram", "roblox")
            ):
                add_gap(
                    f"No platform-check result is present for handle "
                    f"'{_single_line(handle, 80)}'."
                )
        for domain in observed_domains[:2]:
            if not covered("domain", domain):
                add_gap(
                    f"No domain-module result is present for '{_single_line(domain, 80)}'."
                )

        value_sets: dict[str, set[str]] = {}
        for group in evidence_groups:
            value_sets.setdefault(group["family"], set()).add(group["key"])
        name_keys = {_single_line(value, 200).casefold() for value in person_values}
        seed_context = {
            "email": value_sets.get("email", set()),
            "domain": value_sets.get("domain", set()) | {domain.casefold() for domain in email_domains},
            "username": value_sets.get("handle", set()),
            "ip": value_sets.get("ip", set()),
            "phone": value_sets.get("phone", set()),
            "wallet": value_sets.get("wallet", set()),
            "file": value_sets.get("file", set()),
            "geoint": value_sets.get("coordinate", set()) | value_sets.get("aircraft", set())
            | value_sets.get("vessel", set()),
            "url": value_sets.get("url", set()),
            "keyword": set().union(*value_sets.values()) if value_sets else set(),
        }
        for seed in seed_items[:4]:
            if not _seed_corroborated(seed, seed_context, name_keys):
                add_gap(
                    f"Seed '{_single_line(seed['raw'], 60)}' is not corroborated by any "
                    "collected entity."
                )

    for result in result_records[:6]:
        key = _single_line(result["key"] or result["title"] or "unknown", 40)
        target = _single_line(result["target"] or "(no target)", 80)
        if result["status"] == "failed":
            add_gap(
                f"Module '{key}' failed on '{target}' with {len(result['errors'])} error(s); "
                "evidence may be incomplete."
            )
        elif result["status"] == "skipped":
            add_gap(f"Module '{key}' was skipped for '{target}'; the target was not checked.")
        elif result["status"] == "partial" or result["errors"]:
            detail = (
                f"{len(result['errors'])} error(s)" if result["errors"]
                else f"status '{result['status']}'"
            )
            add_gap(
                f"Module '{key}' on '{target}' returned partial evidence ({detail}); "
                "some checks did not complete."
            )
    if records and not result_records:
        add_gap("No module results supplied; candidate steps are unexecuted suggestions.")

    # -- corroboration lines ---------------------------------------------------
    def corroboration_line(group: dict[str, Any]) -> str:
        family = "" if group["family"] == "other" else f" ({group['family']})"
        sources = group["sources"]
        independent = {
            info["name"].casefold(): info for info in _independent(sources)
        }
        strong_evidence = group["has_strong_evidence"]
        label = "CORROBORATED" if strong_evidence else "WEAKLY CORROBORATED"
        return _fit(
            f"{label} by {group['independent_count']} independent sources: "
            f"{_single_line(group['value'], 80)}{family} — "
            f"{_describe_sources(independent)}"
        )

    def conflict_lines() -> list[str]:
        lines: list[str] = []
        named = [
            entry for entry in names_index
            if entry["display"]
        ]
        if len(named) >= 2:
            shown = "; ".join(
                _single_line(entry["display"], 40)
                for entry in sorted(named, key=lambda entry: entry["display"].casefold())[:3]
            )
            lines.append(
                _fit(
                    f"CONFLICT (identity ambiguity): {len(named)} distinct person names "
                    f"observed ({shown}); identity is not settled."
                )
            )
        handle_keys = {
            group["key"] for group in evidence_groups if group["family"] == "handle"
        } | {local for local in all_email_locals}
        for key in sorted(handle_keys):
            matching = sorted(
                {
                    entry["display"]
                    for entry in named
                    if key in entry["variants"] or key in entry["tokens"]
                },
                key=str.casefold,
            )
            if len(matching) >= 2:
                lines.append(
                    _fit(
                        f"CONFLICT (ambiguous link): handle/local-part '{_single_line(key, 50)}' "
                        f"matches multiple observed person names ({'; '.join(_single_line(n, 30) for n in matching[:3])})."
                    )
                )
        return lines

    corr_lines: list[str] = []
    ordered_groups = sorted(
        corroborated_groups,
        key=lambda group: (
            not group["has_strong_evidence"],
            -group["independent_count"],
            group["family"],
            group["key"],
        ),
    )
    for group in ordered_groups:
        corr_lines.append(corroboration_line(group))
    if len(corr_lines) > 30:
        omitted = len(corr_lines) - 30
        corr_lines = corr_lines[:30]
        corr_lines.append(f"… {omitted} more corroborated value(s) not shown.")
    conflicts = conflict_lines()
    corr_lines.extend(conflicts)
    if not corr_lines:
        corr_lines = ["No value corroborated across multiple independent sources."]
    elif not corroborated_groups:
        corr_lines.insert(0, "No value corroborated across multiple independent sources.")

    # -- sections --------------------------------------------------------------
    summary_lines: list[str] = []
    if records:
        distinct_values = len(evidence_groups)
        type_counts = Counter(record["etype"] for record in records)
        counts_text = ", ".join(
            f"{etype}={count}"
            for etype, count in sorted(
                type_counts.items(), key=lambda item: (-item[1], item[0])
            )[:8]
        )
        if len(type_counts) > 8:
            counts_text += f", +{len(type_counts) - 8} more"
        independent_count = len(_independent(sources_all))
        source_names = sorted(
            {info["name"] for info in sources_all.values()}, key=str.casefold
        )
        shown_sources = ", ".join(_single_line(name, 45) for name in source_names[:5])
        if len(source_names) > 5:
            shown_sources += f", +{len(source_names) - 5} more"
        summary_lines.append(
            _fit(
                f"Entities: {len(records)}; distinct values: {distinct_values}; "
                f"types: {len(type_counts)}"
            )
        )
        summary_lines.append(_fit(f"Entity counts: {counts_text}"))
        summary_lines.append(
            _fit(
                f"Distinct sources: {len(sources_all)} (independent: {independent_count})"
            )
        )
        if shown_sources:
            summary_lines.append(_fit(f"Sources: {shown_sources}"))
    else:
        summary_lines.append("Entities: 0 (no entity evidence supplied).")
    if result_records:
        status_counts = Counter(result["status"] or "unknown" for result in result_records)
        status_text = ", ".join(
            f"{status}={count}"
            for status, count in sorted(
                status_counts.items(), key=lambda item: (-item[1], item[0])
            )
        )
        summary_lines.append(
            _fit(f"Results: {len(result_records)}; status: {status_text}")
        )
        modules = sorted({result["key"] for result in result_records if result["key"]})
        if modules:
            summary_lines.append(_fit("Modules run: " + ", ".join(modules)))
        if any(result["errors"] for result in result_records):
            error_total = sum(len(result["errors"]) for result in result_records)
            summary_lines.append(f"Module errors recorded: {error_total}")
    else:
        summary_lines.append("Results: none supplied.")
    if seed_items:
        seed_kinds = Counter(seed["kind"] for seed in seed_items)
        kinds_text = ", ".join(
            f"{kind}={count}"
            for kind, count in sorted(
                seed_kinds.items(), key=lambda item: (-item[1], item[0])
            )
        )
        summary_lines.append(_fit(f"Seeds: {len(seed_items)} ({kinds_text})"))
    summary_lines.append(
        "Facts are observed value/source pairs; hypotheses and candidate steps are inferences."
    )

    def _org_only(item: dict[str, Any]) -> bool:
        etypes = {
            str(entity.get("etype", "")).lower()
            for entity in (item.get("entities") or [])
            if isinstance(entity, Mapping)
        }
        return bool(etypes) and etypes <= {"org"}

    org_hypotheses = [
        item for item in hypotheses if item["kind"] == "identity" and _org_only(item)
    ]
    if org_hypotheses:
        org_text = "; ".join(
            f"{_single_line(item['value'], 50)} [{item['confidence']}]"
            for item in org_hypotheses[:8]
        )
        summary_lines.append(
            _fit(f"Organisation/infrastructure entities (not personal identity): {org_text}")
        )

    identity_lines = [
        _fit(
            f"[{item['confidence']}] {_single_line(item['value'], 70)} ({item['kind']}) — "
            f"{_single_line(item['reason'], 110)}"
        )
        for item in hypotheses
        if item["kind"] in {"identity", "handle"} and not _org_only(item)
    ]
    if not identity_lines:
        identity_lines = ["No person or handle candidates identified."]

    email_hypotheses = [item for item in hypotheses if item["kind"] == "email"]
    email_lines: list[str] = []
    for item in email_hypotheses:
        email_lines.append(
            _fit(
                f"[{item['confidence']}] {_single_line(item['value'], 70)} (email) — "
                f"{_single_line(item['reason'], 110)}"
            )
        )
    if not email_hypotheses:
        email_lines.append("No email addresses observed.")
    else:
        locals_by_domain: dict[str, set[str]] = {}
        for group in evidence_groups:
            if group["family"] != "email" or "@" not in group["value"]:
                continue
            local, _, domain = group["value"].rpartition("@")
            locals_by_domain.setdefault(domain, set()).add(local)
        for domain in sorted(locals_by_domain):
            locals_sorted = sorted(locals_by_domain[domain])
            styles = sorted({_local_part_style(local) for local in locals_sorted})
            sample = ", ".join(_single_line(local, 30) for local in locals_sorted[:2])
            email_lines.append(
                _fit(
                    f"Likely email pattern on {_single_line(domain, 60)}: "
                    f"{', '.join(styles)} local part(s), e.g. {sample} "
                    "(derived from observed addresses; not proof of other addresses)."
                )
            )
        email_lines.append(
            "Note: observed addresses are not verified ownership without independent corroboration."
        )

    source_mix_lines: list[str] = []
    ordered_sources = sorted(
        sources_all.values(),
        key=lambda info: (-info["count"], info["name"].casefold()),
    )
    for info in ordered_sources:
        count = info["count"]
        noun = "entity" if count == 1 else "entities"
        source_mix_lines.append(
            _fit(
                f"{_single_line(info['name'], 60)} — {count} {noun} "
                f"[{_source_tag(info)}]"
            )
        )
    independent_count = len(_independent(sources_all))
    if sources_all:
        source_mix_lines.append(
            _fit(
                f"Independent sources: {independent_count} of {len(sources_all)} distinct."
            )
        )
    if any(info["class"] == "self_reported" for info in sources_all.values()):
        source_mix_lines.append(
            "Note: self-reported profile data is low-weight and not independent verification."
        )
    if any(
        info["class"] in {"breach", "unverified"} for info in sources_all.values()
    ):
        source_mix_lines.append(
            "Note: breach/aggregator data is unverified and may be stale; treat it as leads."
        )
    if any(info["class"] in {"echo", "unknown"} for info in sources_all.values()):
        source_mix_lines.append(
            "Note: target-validation echoes and unknown-provenance sources are not independent evidence."
        )

    sections = {
        "EVIDENCE SUMMARY": summary_lines,
        "IDENTITY CANDIDATES": identity_lines,
        "EMAIL CANDIDATES": email_lines,
        "CORROBORATION": corr_lines,
        "GAPS & NEXT CHECKS": list(gaps),
        "SOURCE MIX": source_mix_lines,
    }

    entity_counts = dict(
        sorted(Counter(record["etype"] for record in records).items())
    )
    source_counts = {
        info["name"]: info["count"]
        for info in sorted(
            sources_all.values(), key=lambda info: (-info["count"], info["name"].casefold())
        )
    }
    domains = sorted(set(observed_domains) | set(email_domains), key=str.casefold)
    return {
        "sections": sections,
        "hypotheses": hypotheses,
        "candidate_steps": candidate_steps,
        "gaps": gaps,
        "entity_counts": entity_counts,
        "emails": email_values,
        "handles": handle_values,
        "domains": domains,
        "source_counts": source_counts,
        "seeds": seed_items,
        # Extra context used by gaps/other layers; harmless for callers.
        "corroborated": [
            {
                "family": group["family"],
                "value": group["value"],
                "independent_sources": group["independent_count"],
                "confidence": group["confidence"],
            }
            for group in ordered_groups
        ],
    }


def _seed_corroborated(
    seed: dict[str, str],
    context: dict[str, set[str]],
    name_keys: set[str],
) -> bool:
    """True when a seed's value appears in the collected evidence."""
    kind = seed["kind"]
    value = _single_line(seed["value"], 200)
    key = value.casefold()
    if kind == "keyword":
        if key in context.get("keyword", set()):
            return True
        if _looks_like_full_name(value):
            return key in name_keys
        if _looks_like_handle(value):
            return key in context.get("username", set())
        return False
    if kind == "url":
        if key in context.get("url", set()):
            return True
        try:
            host = (urlsplit(value).hostname or "").casefold()
        except ValueError:
            return False
        return bool(host) and host in context.get("domain", set())
    if kind == "geoint":
        return key in context.get("geoint", set())
    return key in context.get(kind, set())


def _local_part_style(local: str) -> str:
    if "." in local:
        return "dot-separated"
    if "_" in local:
        return "underscore-separated"
    if "-" in local:
        return "hyphen-separated"
    if "+" in local:
        return "plus-tagged"
    return "alphanumeric"


def _empty_result() -> dict[str, Any]:
    return {
        "sections": {name: [] for name in SECTION_NAMES},
        "hypotheses": [],
        "candidate_steps": [],
        "gaps": [],
        "entity_counts": {},
        "emails": [],
        "handles": [],
        "domains": [],
        "source_counts": {},
        "seeds": [],
        "corroborated": [],
    }


__all__ = ["ALLOWED_MODULES", "SECTION_NAMES", "analyze_evidence"]
