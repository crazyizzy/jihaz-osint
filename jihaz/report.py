"""Safe reporting + export layer for JIHĀZ-OSINT (stdlib only).

Public API (see CONTRACT.md):

* :func:`render_dossier_html` / :func:`write_dossier` — self-contained dark
  dossier.  Every dynamic value (case metadata, targets, scraped sections,
  findings, errors, run history and AI text) goes through
  :func:`jihaz.util.html_escape`; links are only built for validated HTTP(S)
  URLs.
* :func:`write_graph` — the interactive canvas constellation, with data
  embedded through :func:`jihaz.util.json_for_script`, a bounded node count,
  deduplicated links and canvas/DOM-text-only labels (:func:`read`-safe).
* :func:`render_markdown`, :func:`export_case` — Markdown, CSV (formula
  neutralized), JSON and STIX 2.1 exports.
* :func:`build_stix_bundle` — valid STIX 2.1 bundle with an identity SDO,
  indicator objects mapped from entity types and ``x-jihaz-entity`` custom
  objects for the remaining types.

The module has no dependency on :mod:`jihaz.ai` (AI briefs are accepted as
plain strings, dicts or ``AIBrief``-like objects) and never touches the network.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, util

__all__ = [
    "render_dossier_html",
    "write_dossier",
    "write_graph",
    "export_case",
    "render_markdown",
    "build_stix_bundle",
]

_RISK_LEVELS = ("info", "low", "medium", "high")
_RISK_ALIASES = {
    "informational": "info",
    "none": "info",
    "unknown": "info",
    "med": "medium",
    "moderate": "medium",
    "crit": "high",
    "critical": "high",
}
_STATUSES = ("ok", "partial", "failed", "skipped")
_STATUS_ALIASES = {
    "error": "failed",
    "failure": "failed",
    "success": "ok",
    "complete": "ok",
    "completed": "ok",
    "done": "ok",
    "skip": "skipped",
}
_FINDINGS_HEADERS = ("Type", "Value", "Source", "Confidence", "Detail", "Timestamp")

_ETYPE_COLORS = {
    "ip": "#60a5fa", "ipv4": "#60a5fa", "ipv6": "#60a5fa", "cidr": "#60a5fa", "asn": "#60a5fa",
    "domain": "#c084fc", "subdomain": "#c084fc", "host": "#c084fc", "hostname": "#c084fc",
    "url": "#818cf8", "onion": "#a855f7",
    "email": "#f472b6", "username": "#f472b6", "handle": "#f472b6", "profile": "#f472b6",
    "person": "#f472b6", "org": "#f472b6",
    "phone": "#2dd4bf",
    "hash": "#fb923c", "file": "#fb923c", "cert": "#fbbf24",
    "breach": "#f87171", "cve": "#fbbf24",
    "wallet": "#34d399", "tx": "#34d399",
    "coordinate": "#22d3ee", "location": "#22d3ee", "aircraft": "#22d3ee", "vessel": "#22d3ee",
}
_ETYPE_FALLBACK_PALETTE = ("#94a3b8", "#a78bfa", "#f0abfc", "#7dd3fc", "#86efac", "#fdba74", "#fca5a5")

_GRAPH_NODE_CAP = 600
_GRAPH_CASE_CAP = 80
_GRAPH_LABEL_LEN = 38
_GRAPH_ALERT_TYPES = {"breach", "cve", "onion", "wallet", "tx"}


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def _one_line(value: Any, maxlen: int | None = None) -> str:
    """Collapse untrusted text to a single control-free line."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = util.strip_ansi(text)
    text = re.sub(r"\s+", " ", text).strip()
    if maxlen is not None:
        text = util.truncate(text, maxlen)
    return text


def _text_preserve(value: Any) -> str:
    """Strip ANSI/control characters while keeping line structure."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    lines = [util.strip_ansi(line) for line in text.split("\n")]
    return "\n".join(lines).strip()


def _pick(item: Any, *names: str, default: Any = "") -> Any:
    """Read the first present field from a mapping or an object."""
    if isinstance(item, Mapping):
        for name in names:
            if name in item and item[name] is not None:
                return item[name]
        return default
    for name in names:
        value = getattr(item, name, None)
        if value is not None:
            return value
    return default


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, Mapping)):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _string_list(value: Any) -> list[str]:
    """Normalize a list-like field to non-empty single-line strings."""
    items: list[str] = []
    for item in _as_list(value):
        text = _one_line(item)
        if text:
            items.append(text)
    return items


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return _one_line(value).lower() in {"1", "true", "yes", "y", "on", "authorized"}


# ---------------------------------------------------------------------------
# Input normalization (tolerates Case/ModuleResult/Finding objects and dicts)
# ---------------------------------------------------------------------------
_CASE_FIELDS = ("name", "module", "target", "authorized", "scope_note", "created_at", "status", "extra")


def _normalize_case(case: Any) -> dict[str, Any]:
    """Normalize a Case object or case dict into a render/export row."""
    raw: dict[str, Any] = {}
    if isinstance(case, Mapping):
        raw = dict(case)
    elif case is not None:
        for name in _CASE_FIELDS:
            if hasattr(case, name):
                raw[name] = getattr(case, name)

    managed = set(_CASE_FIELDS) | {"path", "case_dir", "dir", "base_dir", "created", "key"}
    extra_out: dict[str, Any] = {}
    for key, value in raw.items():
        if isinstance(key, str) and key not in managed and not callable(value):
            extra_out[key] = value
    extra = raw.get("extra")
    if isinstance(extra, Mapping):
        for key, value in extra.items():
            if isinstance(key, str) and not callable(value):
                extra_out[key] = value

    row: dict[str, Any] = {
        "name": _one_line(raw.get("name", "")) or "unknown",
        "module": _one_line(raw.get("module", raw.get("key", ""))),
        "target": _one_line(raw.get("target", "")),
        "authorized": _truthy(raw.get("authorized", False)),
        "scope_note": _text_preserve(raw.get("scope_note", "")),
        "created_at": _one_line(raw.get("created_at", raw.get("created", ""))),
        "status": _one_line(raw.get("status", "")) or "open",
    }
    if extra_out:
        row["extra"] = extra_out
    return row


def _normalize_entity(item: Any) -> dict[str, Any] | None:
    """Normalize a DB entity row or Finding into a uniform dict."""
    if item is None:
        return None
    etype = _one_line(_pick(item, "etype", "type", default="other")) or "other"
    val = _text_preserve(_pick(item, "val", "value"))
    if not val:
        return None
    eid = _pick(item, "id", default=None)
    return {
        "id": eid if isinstance(eid, (int, str)) and not isinstance(eid, bool) else None,
        "case_name": _one_line(_pick(item, "case_name", "case", default="")),
        "ts": _one_line(_pick(item, "ts", "timestamp", default="")),
        "etype": etype,
        "val": val,
        "src": _one_line(_pick(item, "src", "source", default="unknown")) or "unknown",
        "confidence": _one_line(_pick(item, "confidence", default="medium")) or "medium",
        "detail": _text_preserve(_pick(item, "detail", default="")),
    }


def _normalize_entities(items: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _as_list(items):
        row = _normalize_entity(item)
        if row is not None:
            rows.append(row)
    return rows


def _normalize_sections(value: Any) -> dict[str, list[str]]:
    """Normalize section mappings (tolerating scalar/list items and pair lists)."""
    out: dict[str, list[str]] = {}
    if value is None:
        return out
    pairs: list[tuple[Any, Any]] = []
    if isinstance(value, Mapping):
        pairs = list(value.items())
    elif isinstance(value, (list, tuple)):
        for entry in value:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                pairs.append((entry[0], entry[1]))
    for name, items in pairs:
        key = _one_line(name) or "section"
        if items is None:
            entries: list[Any] = []
        elif isinstance(items, (str, bytes)):
            entries = [items]
        elif isinstance(items, Mapping):
            entries = [f"{k}: {v}" for k, v in items.items()]
        else:
            try:
                entries = list(items)
            except TypeError:
                entries = [items]
        bucket = out.setdefault(key, [])
        for item in entries:
            text = _text_preserve(item)
            if text:
                bucket.append(text)
    return out


def _normalize_result(result: Any, index: int = 0) -> dict[str, Any] | None:
    """Normalize a ModuleResult or result dict; return None for empty input."""
    raw: dict[str, Any] = {}
    if isinstance(result, Mapping):
        raw = dict(result)
    else:
        to_dict = getattr(result, "to_dict", None)
        if callable(to_dict):
            try:
                candidate = to_dict()
            except Exception:  # noqa: BLE001 - tolerate broken legacy objects
                candidate = None
            if isinstance(candidate, Mapping):
                raw = dict(candidate)
        if not raw:
            for name in ("key", "title", "target", "sections", "findings", "errors", "status", "risk",
                         "duration_ms"):
                if hasattr(result, name):
                    raw[name] = getattr(result, name)
    if not raw:
        return None
    target = _one_line(raw.get("target", ""))
    key = _one_line(raw.get("key", "")) or "module"
    title = _one_line(raw.get("title", "")) or (f"{key}: {target}" if target else key)
    status_text = _one_line(raw.get("status", "")).lower()
    status = _STATUS_ALIASES.get(status_text, status_text)
    if status not in _STATUSES:
        status = "ok"
    risk_text = _one_line(raw.get("risk", "")).lower()
    risk = _RISK_ALIASES.get(risk_text, risk_text)
    if risk not in _RISK_LEVELS:
        risk = "info"
    findings = [row for row in (_normalize_entity(f) for f in _as_list(raw.get("findings"))) if row]
    errors = [_text_preserve(err) for err in _as_list(raw.get("errors")) if _text_preserve(err)]
    return {
        "key": key,
        "title": title,
        "target": target,
        "sections": _normalize_sections(raw.get("sections")),
        "findings": findings,
        "errors": errors,
        "status": status,
        "risk": risk,
        "duration_ms": max(0, _safe_int(raw.get("duration_ms"), 0)),
    }


def _as_results(results: Any) -> list[dict[str, Any]]:
    if results is None or isinstance(results, (str, bytes)):
        return []
    if isinstance(results, Mapping) or hasattr(results, "sections") or hasattr(results, "to_dict"):
        items = [results]
    else:
        items = _as_list(results)
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if item is None or isinstance(item, (str, bytes)):
            continue
        row = _normalize_result(item, index)
        if row is not None:
            rows.append(row)
    return rows


def _normalize_runs(runs: Any) -> list[dict[str, Any]]:
    """Normalize DB run rows; ``result_json`` is deliberately not rendered."""
    rows: list[dict[str, Any]] = []
    for item in _as_list(runs):
        if item is None:
            continue
        if isinstance(item, Mapping):
            raw = dict(item)
        else:
            raw = {}
            for name in ("id", "case_name", "module", "target", "status", "started_at", "finished_at",
                         "error"):
                if hasattr(item, name):
                    raw[name] = getattr(item, name)
        if not raw:
            continue
        row = {
            "id": _safe_int(raw.get("id"), 0),
            "case_name": _one_line(raw.get("case_name", "")),
            "module": _one_line(raw.get("module", "")),
            "target": _one_line(raw.get("target", "")),
            "status": _one_line(raw.get("status", "")) or "unknown",
            "started_at": _one_line(raw.get("started_at", "")),
            "finished_at": _one_line(raw.get("finished_at", "")),
            "error": _text_preserve(raw.get("error", "")),
        }
        # Kept for JSON export fidelity; dossier/Markdown never render it.
        if "result_json" in raw:
            row["result_json"] = raw.get("result_json", "")
        rows.append(row)
    return rows


def _results_from_runs(runs: Any) -> list[dict[str, Any]]:
    """Parse run ``result_json`` payloads into result dicts (invalid ones skipped)."""
    parsed: list[dict[str, Any]] = []
    for item in _as_list(runs):
        if item is None:
            continue
        raw_json = _pick(item, "result_json", default="")
        if not raw_json:
            continue
        obj: Any = raw_json
        if isinstance(raw_json, (str, bytes)):
            text = raw_json.decode("utf-8", errors="replace") if isinstance(raw_json, bytes) else raw_json
            try:
                obj = json.loads(text)
            except (ValueError, TypeError):
                continue
        if isinstance(obj, Mapping):
            parsed.append(dict(obj))
    return parsed


def _risk_summary(result_rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute risk counts and the highest risk from module risk values."""
    counts = {level: 0 for level in _RISK_LEVELS}
    for row in result_rows:
        risk = str(row.get("risk", "info"))
        if risk not in counts:
            risk = "info"
        counts[risk] += 1
    overall = "info"
    for level in _RISK_LEVELS:
        if counts[level] > 0:
            overall = level
    return {"total": len(result_rows), "counts": counts, "overall": overall}


def _findings_for(case_row: Mapping[str, Any], result_rows: Sequence[Mapping[str, Any]],
                  entity_rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Findings table rows: canonical entities, or result findings when none were persisted."""
    if entity_rows:
        return [dict(row) for row in entity_rows]
    rows: list[dict[str, Any]] = []
    for result in result_rows:
        for finding in result["findings"]:
            row = dict(finding)
            if not row.get("case_name"):
                row["case_name"] = case_row["name"]
            rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Entity colors
# ---------------------------------------------------------------------------
def _entity_color(etype: Any) -> str:
    """Return a fixed-palette hex color for an entity type."""
    name = _one_line(etype).lower()
    if name in _ETYPE_COLORS:
        return _ETYPE_COLORS[name]
    digest = 0
    for char in name:
        digest = (digest * 31 + ord(char)) & 0xFFFFFFFF
    return _ETYPE_FALLBACK_PALETTE[digest % len(_ETYPE_FALLBACK_PALETTE)]


# ---------------------------------------------------------------------------
# HTML helpers (dossier)
# ---------------------------------------------------------------------------
def _is_http_url(text: str) -> bool:
    """True only for absolute http/https URLs without whitespace."""
    if not text or len(text) > 8192:
        return False
    if any(char.isspace() for char in text):
        return False
    try:
        util.validate_http_url(text)
    except (ValueError, TypeError):
        return False
    return True


def _html_link_or_text(value: Any, *, limit: int | None = None) -> str:
    """Escape a value; wrap it in an <a> only when it is a validated HTTP(S) URL."""
    raw = _text_preserve(value)
    stripped = raw.strip()
    if _is_http_url(stripped) and (limit is None or len(stripped) <= limit):
        url = util.validate_http_url(stripped)
        label = util.truncate(stripped, limit) if limit is not None else stripped
        return (
            f'<a href="{util.html_escape(url)}" rel="noopener noreferrer nofollow" target="_blank">'
            f"{util.html_escape(label)}</a>"
        )
    display = util.truncate(_one_line(raw), limit) if limit is not None else _one_line(raw)
    if not display:
        return '<span class="muted">—</span>'
    return util.html_escape(display)


def _badge(label: str, css_class: str) -> str:
    return f'<span class="badge {util.html_escape(css_class)}">{util.html_escape(label)}</span>'


def _normalize_ai_brief(ai_brief: Any, ai_model: Any) -> tuple[str, str, str, dict[str, Any] | None]:
    """Return (text, model, error, meta) from an AIBrief, dict or plain string.

    ``meta`` is None only when no AI brief was supplied at all.
    """
    if ai_brief is None:
        return "", _one_line(ai_model), "", None
    text = ""
    model = _one_line(ai_model)
    error = ""
    meta: dict[str, Any] = {}
    if isinstance(ai_brief, Mapping):
        text = _text_preserve(ai_brief.get("text", ""))
        model = model or _one_line(ai_brief.get("model", ""))
        error = _one_line(ai_brief.get("error", ""))
        for key in ("chunks", "used_chars", "dropped_chars"):
            value = ai_brief.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                meta[key] = value
        ok = ai_brief.get("ok")
    elif isinstance(ai_brief, (str, bytes)):
        text = _text_preserve(ai_brief)
        ok = None
    else:
        text = _text_preserve(getattr(ai_brief, "text", "") or "")
        model = model or _one_line(getattr(ai_brief, "model", ""))
        error = _one_line(getattr(ai_brief, "error", ""))
        for key in ("chunks", "used_chars", "dropped_chars"):
            value = getattr(ai_brief, key, None)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                meta[key] = value
        ok = getattr(ai_brief, "ok", None)
    if not isinstance(ai_brief, (str, bytes)):
        source = ai_brief if isinstance(ai_brief, Mapping) else None
        for key in ("warnings", "unverified"):
            raw_list = source.get(key) if source is not None else getattr(ai_brief, key, None)
            items = _string_list(raw_list)
            if items:
                meta[key] = items
    if ok is False and not text and not error:
        error = "AI brief unavailable"
    if not text and not error:
        error = "AI brief unavailable (no text was produced)"
    return text, model, error, meta


def _ai_meta_text(meta: Mapping[str, Any]) -> str:
    bits: list[str] = []
    if "chunks" in meta:
        bits.append(f"chunks: {_safe_int(meta['chunks'])}")
    if "used_chars" in meta:
        bits.append(f"input chars used: {_safe_int(meta['used_chars'])}")
    if "dropped_chars" in meta:
        bits.append(f"input chars omitted: {_safe_int(meta['dropped_chars'])}")
    return " · ".join(bits)


def _render_summary_cards(result_rows: Sequence[Mapping[str, Any]],
                          entity_rows: Sequence[Mapping[str, Any]],
                          run_rows: Sequence[Mapping[str, Any]],
                          findings: Sequence[Mapping[str, Any]]) -> list[str]:
    e = util.html_escape
    cards = [
        ("Module results", len(result_rows)),
        ("Entities", len(entity_rows)),
        ("Findings rows", len(findings)),
        ("Runs", len(run_rows)),
        ("Module errors", sum(len(row["errors"]) for row in result_rows)),
    ]
    out = ['<section id="overview" class="cards">']
    for label, value in cards:
        out.append(
            f'<div class="card"><span class="card-value">{e(util.human_int(value))}</span>'
            f'<span class="card-label">{e(label)}</span></div>'
        )
    out.append("</section>")
    return out


def _render_metadata_section(case_row: Mapping[str, Any]) -> list[str]:
    e = util.html_escape
    authorized = bool(case_row["authorized"])
    auth_badge = _badge("AUTHORIZED: YES", "auth-yes") if authorized else _badge("AUTHORIZED: NO", "auth-no")
    items = [
        ("Case", e(case_row["name"])),
        ("Module", e(case_row["module"] or "—")),
        ("Target", e(case_row["target"] or "—")),
        ("Created", e(case_row["created_at"] or "—")),
        ("Status", e(case_row["status"] or "—")),
        ("Authorized", auth_badge),
        ("Generated", e(util.utc_iso())),
    ]
    out = ['<section id="case-metadata">', "<h2>Case Metadata</h2>", '<dl class="meta-grid">']
    for label, value_html in items:
        out.append(
            f'<div class="meta-item"><dt>{e(label)}</dt><dd>{value_html}</dd></div>'
        )
    out.append("</dl>")
    scope = case_row["scope_note"]
    if scope:
        out.append(f'<h3 class="subhead">Scope note</h3><pre class="scope-note">{e(scope)}</pre>')
    else:
        out.append('<p class="muted">No scope note recorded.</p>')
    out.append("</section>")
    return out


def _render_risk_section(risk: Mapping[str, Any]) -> list[str]:
    e = util.html_escape
    out = ['<section id="risk-summary">', "<h2>Risk Summary</h2>"]
    if risk["total"] == 0:
        out.append('<p class="muted">No module results were supplied, so no module risk ratings are available.</p>')
        out.append("</section>")
        return out
    overall = str(risk["overall"])
    out.append(
        '<p class="risk-overall">Overall module risk: '
        + _badge(overall.upper(), "risk-" + overall)
        + "</p>"
    )
    out.append('<div class="risk-grid">')
    for level in _RISK_LEVELS:
        count = risk["counts"].get(level, 0)
        out.append(
            '<div class="risk-card">'
            + _badge(level.upper(), "risk-" + level)
            + f'<span class="risk-count">{e(util.human_int(count))}</span></div>'
        )
    out.append("</div>")
    out.append(
        '<p class="note">Computed from the '
        + e(util.human_int(risk["total"]))
        + " module result risk rating(s) supplied for this dossier. It reflects what the modules "
        "reported and is not an automated severity verdict.</p>"
    )
    out.append("</section>")
    return out


def _render_entity_legend(entity_rows: Sequence[Mapping[str, Any]]) -> list[str]:
    e = util.html_escape
    counts: Counter[str] = Counter(row["etype"] for row in entity_rows)
    out = [
        '<section id="entity-legend">',
        "<h2>Entity Types "
        f'<span class="hint">{e(util.human_int(len(entity_rows)))} entities</span></h2>',
    ]
    if not counts:
        out.append('<p class="muted">No entities recorded for this case.</p>')
    else:
        out.append('<div class="legend">')
        for etype, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0].lower())):
            color = _entity_color(etype)
            out.append(
                '<span class="legend-chip">'
                f'<span class="dot" style="background:{e(color)}"></span>'
                f"{e(etype)} <b>{e(util.human_int(count))}</b></span>"
            )
        out.append("</div>")
    out.append("</section>")
    return out


def _render_ai_section(text: str, model: str, error: str, meta: Mapping[str, Any]) -> list[str]:
    e = util.html_escape
    out = ['<section id="ai-assessment" class="ai-section">']
    out.append(
        "<h2>AI Intelligence Assessment "
        '<span class="ai-flag">MODEL-GENERATED — NOT VERIFIED</span></h2>'
    )
    model_html = f"<code>{e(model)}</code>" if model else '<span class="muted">unspecified</span>'
    out.append(
        f'<p class="ai-meta">Produced by a local language model ({model_html}) from the telemetry '
        "supplied to it. Model output can be wrong, incomplete, or fabricated; corroborate every "
        "statement before acting on it.</p>"
    )
    meta_text = _ai_meta_text(meta)
    if meta_text:
        out.append(f'<p class="ai-meta">{e(meta_text)}</p>')
    if error:
        out.append(f'<p class="warn"><b>AI warning:</b> {e(error)}</p>')
    warnings = meta.get("warnings")
    if isinstance(warnings, list) and warnings:
        out.append(
            '<div class="warn-block"><b>Warnings</b><ul class="warn-list">'
            + "".join(f"<li>{e(item)}</li>" for item in warnings)
            + "</ul></div>"
        )
    unverified = meta.get("unverified")
    if isinstance(unverified, list) and unverified:
        tokens_html = " ".join(f'<code class="unverified">{e(item)}</code>' for item in unverified[:50])
        if len(unverified) > 50:
            tokens_html += " …"
        out.append(
            '<p class="ai-meta"><b>Unverified identifiers (not found in supplied telemetry):</b> '
            + tokens_html + "</p>"
        )
    if text:
        out.append(f'<pre class="ai-text">{e(text)}</pre>')
    else:
        out.append('<p class="muted">No AI brief text was produced.</p>')
    out.append("</section>")
    return out


def _render_result_html(result: Mapping[str, Any]) -> list[str]:
    e = util.html_escape
    out = [
        '<article class="result">',
        '<header class="result-head">',
        f'<h3>{e(result["title"])}</h3>',
        '<div class="badges">'
        + _badge(result["status"].upper(), "status-" + result["status"])
        + _badge(result["risk"].upper() + " RISK", "risk-" + result["risk"])
        + "</div>",
        "</header>",
    ]
    meta_bits = [f"module <b>{e(result['key'])}</b>", f"target <b>{e(result['target'] or '—')}</b>"]
    if result["duration_ms"] > 0:
        meta_bits.append(f"duration <b>{e(util.human_int(result['duration_ms']))} ms</b>")
    if result["findings"]:
        meta_bits.append(f"findings <b>{e(util.human_int(len(result['findings'])))}</b>")
    out.append('<p class="result-meta">' + " · ".join(meta_bits) + "</p>")
    if result["sections"]:
        for name, items in result["sections"].items():
            out.append(f'<h4 class="section-name">{e(name)}</h4>')
            if items:
                out.append(
                    '<ul class="data-list">'
                    + "".join(f"<li>{_html_link_or_text(item)}</li>" for item in items)
                    + "</ul>"
                )
            else:
                out.append('<p class="muted">No entries.</p>')
    else:
        out.append('<p class="muted">No sections reported.</p>')
    if result["errors"]:
        out.append(
            '<div class="errors"><div class="errors-title">Errors</div><ul>'
            + "".join(f"<li>{e(_one_line(err))}</li>" for err in result["errors"])
            + "</ul></div>"
        )
    out.append("</article>")
    return out


def _render_findings_table(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    e = util.html_escape
    out = ['<div class="table-wrap"><table class="findings"><thead><tr>']
    out.extend(f"<th>{e(header)}</th>" for header in _FINDINGS_HEADERS)
    out.append("</tr></thead><tbody>")
    for row in rows:
        out.append(
            "<tr>"
            f'<td class="nowrap">{e(row["etype"])}</td>'
            f'<td class="value-cell">{_html_link_or_text(row["val"], limit=400)}</td>'
            f'<td>{_html_link_or_text(row["src"], limit=200)}</td>'
            f'<td class="nowrap">{e(row["confidence"])}</td>'
            f'<td>{_html_link_or_text(row["detail"], limit=300)}</td>'
            f'<td class="nowrap">{e(_one_line(row["ts"]) or "—")}</td>'
            "</tr>"
        )
    out.append("</tbody></table></div>")
    return out


def _render_errors_section(result_rows: Sequence[Mapping[str, Any]]) -> list[str]:
    e = util.html_escape
    entries = [(row["title"], err) for row in result_rows for err in row["errors"]]
    out = [
        '<section id="errors"><h2>Errors '
        f'<span class="hint">{e(util.human_int(len(entries)))}</span></h2>'
    ]
    if not entries:
        out.append('<p class="muted">No errors recorded by the modules.</p>')
    else:
        out.append('<ul class="error-list">')
        for title, error in entries:
            out.append(f'<li><b>{e(title)}</b>: {e(_one_line(error))}</li>')
        out.append("</ul>")
    out.append("</section>")
    return out


def _render_runs_section(run_rows: Sequence[Mapping[str, Any]]) -> list[str]:
    e = util.html_escape
    out = [
        '<section id="runs"><h2>Run History '
        f'<span class="hint">{e(util.human_int(len(run_rows)))}</span></h2>'
    ]
    if not run_rows:
        out.append('<p class="muted">No run history recorded.</p>')
    else:
        headers = ("#", "Module", "Target", "Status", "Started", "Finished", "Error")
        out.append(
            '<div class="table-wrap"><table><thead><tr>'
            + "".join(f"<th>{e(header)}</th>" for header in headers)
            + "</tr></thead><tbody>"
        )
        for row in run_rows:
            run_id = str(row["id"]) if row["id"] else "—"
            out.append(
                "<tr>"
                f'<td class="nowrap">{e(run_id)}</td>'
                f'<td class="nowrap">{e(row["module"] or "—")}</td>'
                f'<td>{e(util.truncate(row["target"], 160) or "—")}</td>'
                f'<td class="nowrap">{e(row["status"])}</td>'
                f'<td class="nowrap">{e(row["started_at"] or "—")}</td>'
                f'<td class="nowrap">{e(row["finished_at"] or "—")}</td>'
                f'<td>{e(util.truncate(_one_line(row["error"]), 300) or "—")}</td>'
                "</tr>"
            )
        out.append("</tbody></table></div>")
    out.append("</section>")
    return out


_DOSSIER_CSS = """
:root {
  --bg: #05030a; --panel: #0e0a18; --panel-2: #130c22; --line: #2a1745;
  --text: #ece7f8; --muted: #9b8fb5; --accent: #a855f7; --accent-2: #c084fc; --deep: #581c87;
}
* { box-sizing: border-box; }
html { background: var(--bg); }
body {
  margin: 0; padding: 0; color: var(--text); background:
    radial-gradient(1100px 520px at 85% -10%, rgba(168, 85, 247, 0.18), transparent 60%),
    radial-gradient(900px 480px at -10% 20%, rgba(88, 28, 135, 0.22), transparent 60%), var(--bg);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  font-size: 14px; line-height: 1.55;
}
a { color: #d8b4fe; text-decoration: underline; text-underline-offset: 2px; }
a:hover { color: #f3e8ff; }
code { font-family: inherit; color: #e9d5ff; }
.hero {
  padding: 28px clamp(16px, 4vw, 48px) 22px; border-bottom: 1px solid var(--line);
  background: linear-gradient(180deg, rgba(88, 28, 135, 0.35), rgba(5, 3, 10, 0));
}
.brandline { display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; }
.brand { color: var(--accent-2); font-weight: 700; letter-spacing: 3px; font-size: 13px; }
.tag { color: var(--muted); letter-spacing: 2px; font-size: 10px; border: 1px solid var(--line);
  padding: 2px 8px; border-radius: 999px; }
.hero h1 { margin: 10px 0 4px; font-size: clamp(24px, 4vw, 40px); letter-spacing: 1px; color: #faf7ff; }
.case-name { margin: 0 0 14px; color: var(--accent-2); font-size: 15px; word-break: break-word; }
.hero-badges, .badges { display: flex; flex-wrap: wrap; gap: 8px; }
main { padding: 8px clamp(16px, 4vw, 48px) 40px; max-width: 1400px; margin: 0 auto; }
section { margin-top: 30px; }
h2 { font-size: 18px; color: var(--accent-2); letter-spacing: 1px; margin: 0 0 12px;
  padding-bottom: 8px; border-bottom: 1px solid var(--line); }
h3 { font-size: 16px; margin: 0; color: #faf7ff; }
h4 { font-size: 13px; color: #d8b4fe; letter-spacing: 1px; margin: 18px 0 6px;
  text-transform: uppercase; }
.hint { font-size: 11px; color: var(--muted); font-weight: 400; letter-spacing: 1px; margin-left: 8px; }
.note { color: var(--muted); font-size: 12px; margin-top: 10px; }
.muted { color: var(--muted); }
.warn { color: #fbbf24; background: rgba(251, 191, 36, 0.08); border-left: 3px solid #fbbf24;
  padding: 8px 12px; word-break: break-word; }
.warn-block { color: #fbbf24; background: rgba(251, 191, 36, 0.06); border: 1px solid #78350f;
  border-radius: 8px; padding: 10px 14px; margin: 0 0 12px; font-size: 12px; word-break: break-word; }
.warn-list { margin: 6px 0 0; padding-left: 20px; }
.unverified { display: inline-block; background: #2b2410; color: #fbbf24; border: 1px solid #78350f;
  border-radius: 4px; padding: 1px 6px; margin: 2px 0; word-break: break-all; }
.badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 10px;
  letter-spacing: 1.5px; font-weight: 700; border: 1px solid transparent; white-space: nowrap; }
.risk-info { background: #172033; color: #93c5fd; border-color: #1e3a5f; }
.risk-low { background: #0d2622; color: #5eead4; border-color: #115e59; }
.risk-medium { background: #2b2410; color: #fbbf24; border-color: #78350f; }
.risk-high { background: #2d0f1c; color: #fb7185; border-color: #9f1239; }
.status-ok { background: #0c2419; color: #6ee7b7; border-color: #065f46; }
.status-partial { background: #2b2410; color: #fbbf24; border-color: #78350f; }
.status-failed { background: #2d0f1c; color: #fb7185; border-color: #9f1239; }
.status-skipped { background: #1b1b22; color: #a1a1aa; border-color: #3f3f46; }
.status-neutral { background: #1c1230; color: #d8b4fe; border-color: #4c1d95; }
.auth-yes { background: #0c2419; color: #6ee7b7; border-color: #065f46; }
.auth-no { background: #2d0f1c; color: #fb7185; border-color: #9f1239; }
.ver { background: #1c1230; color: #c084fc; border-color: #4c1d95; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px;
  margin-top: 24px; }
.card { background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--accent);
  border-radius: 8px; padding: 12px 14px; display: flex; flex-direction: column; gap: 4px; }
.card-value { font-size: 24px; color: #faf7ff; font-weight: 700; }
.card-label { font-size: 10px; color: var(--muted); letter-spacing: 1.5px; text-transform: uppercase; }
.meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px 22px;
  margin: 0; }
.meta-item { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 10px 14px; }
.meta-item dt { font-size: 10px; color: var(--muted); letter-spacing: 1.5px; text-transform: uppercase; }
.meta-item dd { margin: 4px 0 0; word-break: break-word; }
.subhead { margin-top: 16px; }
.scope-note, .ai-text { background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--accent);
  border-radius: 8px; padding: 14px 16px; white-space: pre-wrap; word-break: break-word; margin: 8px 0 0;
  font-family: inherit; font-size: 13px; }
.risk-overall { margin: 0 0 12px; font-size: 14px; color: var(--text); }
.risk-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; }
.risk-card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px;
  padding: 10px 12px; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.risk-count { font-size: 20px; font-weight: 700; color: #faf7ff; }
.legend { display: flex; flex-wrap: wrap; gap: 8px; }
.legend-chip { display: inline-flex; align-items: center; gap: 7px; background: var(--panel);
  border: 1px solid var(--line); border-radius: 999px; padding: 4px 12px; font-size: 12px;
  color: var(--text); word-break: break-word; }
.legend-chip b { color: #faf7ff; }
.dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; flex: none; }
.ai-section { border: 1px solid #4c1d95; border-radius: 12px; padding: 18px;
  background: linear-gradient(180deg, rgba(88, 28, 135, 0.18), rgba(14, 10, 24, 0.6)); }
.ai-flag { display: inline-block; margin-left: 10px; padding: 2px 9px; border-radius: 999px;
  font-size: 10px; letter-spacing: 1.5px; background: #2b2410; color: #fbbf24;
  border: 1px solid #78350f; vertical-align: middle; }
.ai-meta { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
.ai-section h2 { border-bottom-color: #4c1d95; }
.result { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 16px 18px; margin-top: 14px; }
.result-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between;
  gap: 10px; }
.result-head h3 { word-break: break-word; }
.result-meta { color: var(--muted); font-size: 12px; margin: 8px 0 0; word-break: break-word; }
.result-meta b { color: #e9d5ff; font-weight: 600; }
.data-list { list-style: none; padding: 0; margin: 6px 0 0; }
.data-list li { padding: 6px 10px; border-left: 2px solid #3b0764; background: var(--panel-2);
  border-radius: 4px; margin-top: 5px; word-break: break-word; }
.errors { margin-top: 14px; border-left: 3px solid #fb7185; background: rgba(251, 113, 133, 0.06);
  padding: 8px 12px; border-radius: 4px; }
.errors-title { font-size: 10px; letter-spacing: 1.5px; color: #fb7185; text-transform: uppercase; }
.errors ul, .error-list { margin: 6px 0 0; padding-left: 20px; word-break: break-word; }
.error-list li { margin-top: 5px; }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 10px; background: var(--panel); }
table { border-collapse: collapse; width: 100%; font-size: 12px; }
th { text-align: left; padding: 10px 12px; background: #1a1029; color: var(--accent-2);
  font-size: 10px; letter-spacing: 1.5px; text-transform: uppercase; white-space: nowrap;
  border-bottom: 1px solid var(--line); }
td { padding: 9px 12px; border-bottom: 1px solid #1c1230; vertical-align: top; word-break: break-word; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: rgba(168, 85, 247, 0.06); }
.nowrap { white-space: nowrap; }
.value-cell { max-width: 420px; }
footer { border-top: 1px solid var(--line); padding: 18px clamp(16px, 4vw, 48px) 34px;
  color: var(--muted); font-size: 11px; max-width: 1400px; margin: 0 auto; }
@media print {
  body { background: #ffffff; color: #111111; }
  .result, .card, .meta-item, .table-wrap, .scope-note, .ai-text { background: #ffffff; }
  .hero { background: none; }
}
"""


def render_dossier_html(case: Any, results: Any, entities: Any, runs: Any = None, *,
                        ai_brief: Any = None, ai_model: str = "") -> str:
    """Render a self-contained dossier HTML document (escaped, no external assets)."""
    case_row = _normalize_case(case)
    result_rows = _as_results(results)
    entity_rows = _normalize_entities(entities)
    run_rows = _normalize_runs(runs)
    findings = _findings_for(case_row, result_rows, entity_rows)
    risk = _risk_summary(result_rows)
    ai_text, model, ai_error, ai_meta = _normalize_ai_brief(ai_brief, ai_model)
    e = util.html_escape

    head = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="referrer" content="no-referrer">',
        f"<title>JIHĀZ Dossier — {e(case_row['name'])}</title>",
        f"<style>{_DOSSIER_CSS}</style>",
        "</head>",
        "<body>",
        '<header class="hero">',
        '<div class="brandline"><span class="brand">JIHĀZ AL-ISTIKHBĀRĀT</span>'
        '<span class="tag">LOCAL-FIRST OSINT WORKSTATION</span></div>',
        "<h1>OSINT Dossier</h1>",
        f'<p class="case-name">CASE :: {e(case_row["name"])}</p>',
        '<div class="hero-badges">'
        + _badge("RISK: " + risk["overall"].upper(), "risk-" + risk["overall"])
        + _badge("STATUS: " + case_row["status"].upper(), "status-neutral")
        + (_badge("AUTHORIZED: YES", "auth-yes") if case_row["authorized"]
           else _badge("AUTHORIZED: NO", "auth-no"))
        + _badge("V" + __version__, "ver")
        + "</div>",
        "</header>",
        "<main>",
    ]
    body: list[str] = []
    body.extend(_render_summary_cards(result_rows, entity_rows, run_rows, findings))
    body.extend(_render_metadata_section(case_row))
    body.extend(_render_risk_section(risk))
    body.extend(_render_entity_legend(entity_rows))
    if ai_meta is not None:
        body.extend(_render_ai_section(ai_text, model, ai_error, ai_meta))
    body.append(
        f'<section id="results"><h2>Module Results '
        f'<span class="hint">{e(util.human_int(len(result_rows)))}</span></h2>'
    )
    if result_rows:
        for result in result_rows:
            body.extend(_render_result_html(result))
    else:
        body.append('<p class="muted">No module results were supplied for this dossier.</p>')
    body.append("</section>")
    body.append(
        f'<section id="findings"><h2>Findings '
        f'<span class="hint">{e(util.human_int(len(findings)))}</span></h2>'
    )
    if findings:
        body.extend(_render_findings_table(findings))
    else:
        body.append('<p class="muted">No findings recorded.</p>')
    body.append("</section>")
    body.extend(_render_errors_section(result_rows))
    body.extend(_render_runs_section(run_rows))
    tail = [
        "</main>",
        "<footer>",
        f"<p>Generated by JIHĀZ v{e(__version__)} at {e(util.utc_iso())}. "
        "Treat all collected data as unverified until independently corroborated.</p>",
        "</footer>",
        "</body>",
        "</html>",
    ]
    return "\n".join(head + body + tail)


def _case_dir(case: Any) -> Path:
    """Resolve the case directory for a Case-like object or case dict."""
    if isinstance(case, Mapping):
        for key in ("path", "case_dir", "dir"):
            value = case.get(key)
            if value:
                return Path(str(value)).expanduser()
        base = case.get("base_dir")
        name = case.get("name")
        if base and name:
            return util.safe_join(Path(str(base)).expanduser(), str(name))
        raise ValueError(
            "case dict has no directory: include 'path' (or 'base_dir' and 'name'), or pass a Case object"
        )
    path = getattr(case, "path", None)
    if path:
        return Path(path)
    raise ValueError("case object has no path attribute")


def write_dossier(case: Any, results: Any, entities: Any, runs: Any = None, *,
                  ai_brief: Any = None, ai_model: str = "") -> Path:
    """Write ``DOSSIER.html`` into the case directory (never outside it).

    A :class:`jihaz.case.Case` (anything with a callable ``write_text``) is
    written through ``case.write_text`` so path checks stay centralized.  A
    case dict must provide ``path``/``case_dir``/``dir`` or ``base_dir`` +
    ``name``.  Returns the path of the written dossier.
    """
    html_text = render_dossier_html(case, results, entities, runs, ai_brief=ai_brief, ai_model=ai_model)
    writer = getattr(case, "write_text", None)
    if callable(writer):
        return Path(writer("DOSSIER.html", html_text))
    case_dir = _case_dir(case)
    target = util.safe_join(case_dir, "DOSSIER.html")
    util.atomic_write(target, html_text)
    return target


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------
_MD_ESCAPES = {
    "\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_", "{": "\\{", "}": "\\}",
    "[": "\\[", "]": "\\]", "(": "\\(", ")": "\\)", "#": "\\#", "!": "\\!",
    "|": "\\|", "~": "\\~", "<": "&lt;", ">": "&gt;", "&": "&amp;",
}
_MD_ESCAPE_RE = re.compile(r"[\\`*_{}\[\]()#!|~<>&]")


def _md_escape(value: Any) -> str:
    """Escape untrusted text for Markdown (one line, no HTML, links, or tables)."""
    text = _one_line(value)
    return _MD_ESCAPE_RE.sub(lambda match: _MD_ESCAPES[match.group(0)], text)


def _md_cell(value: Any, limit: int | None = 250) -> str:
    text = _one_line(value)
    if limit is not None:
        text = util.truncate(text, limit)
    if not text:
        return "—"
    return _md_escape(text)


def _md_table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> list[str]:
    """Build a Markdown table; cells must already be escaped/static."""
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return lines


def render_markdown(case: Any, results: Any, entities: Any, runs: Any = None, *,
                    ai_brief: Any = None, ai_model: str = "") -> str:
    """Render a Markdown dossier with escaped tables and optional AI brief."""
    case_row = _normalize_case(case)
    result_rows = _as_results(results)
    entity_rows = _normalize_entities(entities)
    run_rows = _normalize_runs(runs)
    findings = _findings_for(case_row, result_rows, entity_rows)
    risk = _risk_summary(result_rows)
    ai_text, ai_model_name, ai_error, ai_meta = _normalize_ai_brief(ai_brief, ai_model)

    md: list[str] = ["# JIHĀZ AL-ISTIKHBĀRĀT — OSINT Dossier", ""]
    md.append(f"**Case:** {_md_escape(case_row['name'])}")
    md.append("")
    md.append("## Case Metadata")
    md.append("")
    md.extend(_md_table(("Field", "Value"), [
        ("Case", _md_cell(case_row["name"], None)),
        ("Module", _md_cell(case_row["module"], None)),
        ("Target", _md_cell(case_row["target"], None)),
        ("Created", _md_cell(case_row["created_at"], None)),
        ("Status", _md_cell(case_row["status"], None)),
        ("Authorized", "YES" if case_row["authorized"] else "NO"),
        ("Scope note", _md_cell(case_row["scope_note"], 600)),
        ("Generated", _md_cell(util.utc_iso(), None)),
    ]))
    md.append("")
    md.append("## Risk Summary")
    md.append("")
    if risk["total"] == 0:
        md.append("No module results were supplied, so no module risk ratings are available.")
    else:
        md.append(f"**Overall module risk:** {_md_escape(risk['overall'].upper())}")
        md.append("")
        md.extend(_md_table(("Risk", "Modules"), [
            (_md_escape(level.upper()), str(risk["counts"].get(level, 0))) for level in _RISK_LEVELS
        ]))
    md.append("")
    md.append("## Entity Types")
    md.append("")
    if entity_rows:
        counts: Counter[str] = Counter(row["etype"] for row in entity_rows)
        md.extend(_md_table(("Type", "Count"), [
            (_md_cell(etype, None), str(count))
            for etype, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0].lower()))
        ]))
    else:
        md.append("No entities recorded for this case.")
    md.append("")

    if ai_meta is not None:
        md.append("## AI Intelligence Assessment (MODEL-GENERATED — NOT VERIFIED)")
        md.append("")
        model_label = _md_escape(ai_model_name) if ai_model_name else "unspecified"
        md.append(
            f"**Model:** {model_label} — generated locally from supplied telemetry. Model output can "
            "be wrong, incomplete, or fabricated; corroborate independently."
        )
        md.append("")
        meta_text = _ai_meta_text(ai_meta)
        if meta_text:
            md.append(f"**Input:** {_md_escape(meta_text)}")
            md.append("")
        if ai_error:
            md.append(f"> **AI warning:** {_md_escape(ai_error)}")
            md.append("")
        warnings = ai_meta.get("warnings")
        if isinstance(warnings, list):
            for warning in warnings:
                md.append(f"> **Warning:** {_md_escape(warning)}")
            if warnings:
                md.append("")
        unverified = ai_meta.get("unverified")
        if isinstance(unverified, list) and unverified:
            md.append(
                "**Unverified identifiers (not found in supplied telemetry):** "
                + ", ".join(_md_escape(token) for token in unverified[:50])
                + (" …" if len(unverified) > 50 else "")
            )
            md.append("")
        if ai_text:
            for line in ai_text.split("\n"):
                escaped_line = _md_escape(line)
                md.append("> " + escaped_line if escaped_line else ">")
        else:
            md.append("No AI brief text was produced.")
        md.append("")

    md.append("## Module Results")
    md.append("")
    if not result_rows:
        md.append("No module results were supplied for this dossier.")
        md.append("")
    for result in result_rows:
        md.append(f"### {_md_escape(result['title'])} ({_md_escape(result['key'])})")
        md.append("")
        meta_line = (
            f"- **Status:** {_md_escape(result['status'])} · **Risk:** {_md_escape(result['risk'])} "
            f"· **Target:** {_md_escape(result['target'] or '—')}"
        )
        if result["duration_ms"] > 0:
            meta_line += f" · **Duration:** {result['duration_ms']} ms"
        md.append(meta_line)
        md.append("")
        if result["sections"]:
            for name, items in result["sections"].items():
                md.append(f"#### {_md_escape(name)}")
                md.append("")
                if items:
                    for item in items:
                        md.append(f"- {_md_escape(item)}")
                else:
                    md.append("_No entries._")
                md.append("")
        else:
            md.append("_No sections reported._")
            md.append("")
        if result["errors"]:
            md.append("**Errors**")
            md.append("")
            for error in result["errors"]:
                md.append(f"- {_md_escape(error)}")
            md.append("")

    md.append("## Findings")
    md.append("")
    if findings:
        md.extend(_md_table(_FINDINGS_HEADERS, [
            (
                _md_cell(row["etype"], None),
                _md_cell(row["val"], 300),
                _md_cell(row["src"], None),
                _md_cell(row["confidence"], None),
                _md_cell(row["detail"], 300),
                _md_cell(row["ts"], None),
            )
            for row in findings
        ]))
    else:
        md.append("No findings recorded.")
    md.append("")

    md.append("## Errors")
    md.append("")
    error_entries = [(row["title"], err) for row in result_rows for err in row["errors"]]
    if error_entries:
        for title, error in error_entries:
            md.append(f"- **{_md_escape(title)}:** {_md_escape(error)}")
    else:
        md.append("No errors recorded by the modules.")
    md.append("")

    md.append("## Run History")
    md.append("")
    if run_rows:
        md.extend(_md_table(("#", "Module", "Target", "Status", "Started", "Finished", "Error"), [
            (
                str(row["id"]) if row["id"] else "—",
                _md_cell(row["module"], None),
                _md_cell(row["target"], 160),
                _md_cell(row["status"], None),
                _md_cell(row["started_at"], None),
                _md_cell(row["finished_at"], None),
                _md_cell(row["error"], 300),
            )
            for row in run_rows
        ]))
    else:
        md.append("No run history recorded.")
    md.append("")
    md.append("---")
    md.append("")
    md.append(
        f"Generated by JIHĀZ v{_md_escape(__version__)} at {_md_escape(util.utc_iso())}. "
        "Treat all collected data as unverified until independently corroborated."
    )
    return "\n".join(md) + "\n"


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------
def _csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (prefix ``'`` for = + - @ tab CR)."""
    text = "" if value is None else str(value)
    if text[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def _build_csv(case_row: Mapping[str, Any], entity_rows: Sequence[Mapping[str, Any]]) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["case_name", "ts", "etype", "val", "src", "confidence", "detail"])
    for row in entity_rows:
        cell_case = row["case_name"] or case_row["name"]
        cells = (cell_case, row["ts"], row["etype"], row["val"], row["src"], row["confidence"], row["detail"])
        writer.writerow([_csv_cell(cell) for cell in cells])
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# STIX 2.1
# ---------------------------------------------------------------------------
_HASH_ALGORITHMS = {"MD5": 32, "SHA-1": 40, "SHA-256": 64}
_HASH_HINTS = {"md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "sha256": "SHA-256", "sha-256": "SHA-256"}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_IP_TYPES = {"ip", "ipv4", "ipv6", "ipv4-addr", "ipv6-addr", "ip-address", "ip_address", "ipaddress"}
_DOMAIN_TYPES = {"domain", "subdomain", "host", "hostname"}
_URL_TYPES = {"url", "uri"}
_EMAIL_TYPES = {"email", "email-addr", "email_address"}
_HASH_TYPES = {"hash", "file", "md5", "sha1", "sha-1", "sha256", "sha-256"}


def _stix_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stix_timestamp(value: Any) -> str:
    """Normalize a timestamp to STIX UTC ``YYYY-MM-DDTHH:MM:SSZ`` form."""
    text = _one_line(value)
    if text:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError, OverflowError):
            pass
    return _stix_now()


def _stix_pattern_escape(value: str) -> str:
    """Escape a STIX pattern string literal (backslash then single quote)."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stix_hash_pattern(etype: str, value: str) -> str | None:
    if not value or len(value) > 128 or not _HEX_RE.match(value):
        return None
    algorithm = _HASH_HINTS.get(etype)
    if algorithm is None or len(value) != _HASH_ALGORITHMS[algorithm]:
        algorithm = next((name for name, length in _HASH_ALGORITHMS.items() if len(value) == length), None)
    if algorithm is None:
        return None
    return f"[file:hashes.'{algorithm}' = '{_stix_pattern_escape(value.lower())}']"


def _stix_indicator_pattern(etype: str, value: str) -> str | None:
    """Return a STIX 2.1 pattern for natively mappable entity types, else None.

    Values that fail validation (bad IPs, non-HTTP URLs, malformed hashes, ...)
    are not converted into patterns; callers store them as ``x-jihaz-entity``.
    """
    kind = etype.strip().lower()
    raw = value.strip()
    if not raw:
        return None
    if kind in _IP_TYPES:
        try:
            ip = util.parse_ip(raw)
        except ValueError:
            return None
        sco = "ipv4-addr" if ip.version == 4 else "ipv6-addr"
        return f"[{sco}:value = '{_stix_pattern_escape(str(ip))}']"
    if kind in _DOMAIN_TYPES:
        try:
            domain = util.normalize_domain(raw)
        except ValueError:
            return None
        return f"[domain-name:value = '{_stix_pattern_escape(domain)}']"
    if kind in _URL_TYPES:
        try:
            url = util.validate_http_url(raw)
        except ValueError:
            return None
        return f"[url:value = '{_stix_pattern_escape(url)}']"
    if kind in _EMAIL_TYPES:
        try:
            email = util.normalize_email(raw)
        except ValueError:
            return None
        return f"[email-addr:value = '{_stix_pattern_escape(email)}']"
    if kind in _HASH_TYPES:
        return _stix_hash_pattern(kind, raw)
    return None


def _stix_indicator(entity: Mapping[str, Any], pattern: str, case_name: str, created: str,
                    fallback_ts: str) -> dict[str, Any]:
    ts = _stix_timestamp(entity.get("ts") or fallback_ts)
    etype = entity["etype"]
    display = util.truncate(_one_line(entity["val"]), 200)
    obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid4()}",
        "created": created,
        "modified": created,
        "name": util.truncate(f"JIHĀZ {etype}: {display}", 200),
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": ts,
        "x_jihaz_case": case_name,
        "x_jihaz_entity_type": etype,
        "x_jihaz_value": util.truncate(entity["val"], 4000),
        "x_jihaz_source": entity["src"],
        "x_jihaz_confidence": entity["confidence"],
    }
    detail = _one_line(entity.get("detail", ""))
    if detail:
        obj["description"] = util.truncate(detail, 1000)
    if entity.get("ts"):
        obj["x_jihaz_ts"] = entity["ts"]
    return obj


def _stix_custom_entity(entity: Mapping[str, Any], case_name: str, created: str,
                        fallback_ts: str) -> dict[str, Any]:
    ts = _stix_timestamp(entity.get("ts") or fallback_ts)
    obj: dict[str, Any] = {
        "type": "x-jihaz-entity",
        "spec_version": "2.1",
        "id": f"x-jihaz-entity--{uuid.uuid4()}",
        "created": created,
        "modified": created,
        "x_jihaz_case": case_name,
        "x_jihaz_entity_type": entity["etype"],
        "x_jihaz_value": util.truncate(entity["val"], 4000),
        "x_jihaz_source": entity["src"],
        "x_jihaz_confidence": entity["confidence"],
        "x_jihaz_ts": ts,
    }
    detail = _one_line(entity.get("detail", ""))
    if detail:
        obj["x_jihaz_detail"] = util.truncate(detail, 1000)
    return obj


def build_stix_bundle(case: Any, entities: Any, runs: Any = None) -> dict:
    """Build a STIX 2.1 bundle for the case.

    Includes a Jihaz identity SDO, indicator objects for IPv4/IPv6 addresses,
    domain names, URLs, e-mail addresses and MD5/SHA-1/SHA-256 file hashes, and
    ``x-jihaz-entity`` custom objects for all other entity types (including
    values that fail validation for their claimed type).  The bundle id and all
    object ids are random UUIDv4 identifiers.
    """
    case_row = _normalize_case(case)
    entity_rows = _normalize_entities(entities)
    run_rows = _normalize_runs(runs)
    now = _stix_now()
    case_created = _stix_timestamp(case_row["created_at"]) if case_row["created_at"] else now

    identity: dict[str, Any] = {
        "type": "identity",
        "spec_version": "2.1",
        "id": f"identity--{uuid.uuid4()}",
        "created": now,
        "modified": now,
        "name": "JIHĀZ AL-ISTIKHBĀRĀT",
        "description": f"Local-first OSINT workstation (Jihaz v{__version__}) STIX export",
        "identity_class": "system",
        "x_jihaz_case": case_row["name"],
        "x_jihaz_version": __version__,
        "x_jihaz_run_count": len(run_rows),
    }
    objects: list[dict[str, Any]] = [identity]
    seen: set[tuple[str, str, str, str]] = set()
    ordered = sorted(
        entity_rows,
        key=lambda row: (row["etype"].lower(), row["val"], row["src"], row["ts"], row["case_name"]),
    )
    for entity in ordered:
        dedupe = (entity["case_name"], entity["etype"], entity["val"], entity["src"])
        if dedupe in seen:
            continue
        seen.add(dedupe)
        entity_case = entity["case_name"] or case_row["name"]
        pattern = _stix_indicator_pattern(entity["etype"], entity["val"])
        if pattern is not None:
            objects.append(_stix_indicator(entity, pattern, entity_case, case_created, case_created))
        else:
            objects.append(_stix_custom_entity(entity, entity_case, case_created, case_created))
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


# ---------------------------------------------------------------------------
# JSON bundle + export_case
# ---------------------------------------------------------------------------
def _build_json_bundle(case_row: Mapping[str, Any], entity_rows: Sequence[Mapping[str, Any]],
                       run_rows: Sequence[Mapping[str, Any]], results_parsed: Sequence[Mapping[str, Any]],
                       formats: Sequence[str]) -> dict[str, Any]:
    exported_at = util.utc_iso()
    return {
        "schema": "jihaz.case.export.v2",
        "version": __version__,
        "exported_at": exported_at,
        "case": dict(case_row),
        "entities": [dict(row) for row in entity_rows],
        "results": [dict(row) for row in results_parsed],
        "runs": [dict(row) for row in run_rows],
        "metadata": {
            "generator": "jihaz",
            "version": __version__,
            "exported_at": exported_at,
            "formats": list(formats),
            "entity_count": len(entity_rows),
            "result_count": len(results_parsed),
            "run_count": len(run_rows),
            "risk": _risk_summary(_as_results(results_parsed)),
        },
    }


def export_case(case: Any, entities: Any, runs: Any, out_dir: Any, *,
                formats: Sequence[str] = ("json", "md", "csv", "stix")) -> dict[str, Path]:
    """Export the case into ``out_dir`` as JSON bundle, Markdown, CSV and/or STIX.

    Returns a mapping ``format -> written path``.  File names are
    ``<slug>.json``, ``<slug>.md``, ``<slug>.csv`` and ``<slug>.stix.json``
    where ``slug`` is the slugified case name.  Unknown formats raise
    ``ValueError`` before anything is written.
    """
    if isinstance(formats, str):
        formats = (formats,)
    requested: list[str] = []
    for fmt in formats or ():
        name = str(fmt).strip().lower().lstrip(".")
        if name == "markdown":
            name = "md"
        if name not in {"json", "md", "csv", "stix"}:
            raise ValueError(f"unsupported export format: {fmt!r} (expected json, md, csv, stix)")
        if name not in requested:
            requested.append(name)

    out_path = Path(out_dir).expanduser()
    out_path.mkdir(parents=True, exist_ok=True)
    case_row = _normalize_case(case)
    entity_rows = _normalize_entities(entities)
    run_rows = _normalize_runs(runs)
    results_parsed = _results_from_runs(runs)
    base = util.slugify(case_row["name"], maxlen=60, default="case")

    written: dict[str, Path] = {}
    for fmt in requested:
        if fmt == "json":
            path = out_path / f"{base}.json"
            bundle = _build_json_bundle(case_row, entity_rows, run_rows, results_parsed, requested)
            util.atomic_write(path, json.dumps(bundle, ensure_ascii=True, indent=2, default=str) + "\n")
        elif fmt == "md":
            path = out_path / f"{base}.md"
            util.atomic_write(path, render_markdown(case_row, results_parsed, entity_rows, run_rows))
        elif fmt == "csv":
            path = out_path / f"{base}.csv"
            util.atomic_write(path, _build_csv(case_row, entity_rows))
        else:
            path = out_path / f"{base}.stix.json"
            bundle = build_stix_bundle(case_row, entity_rows, run_rows)
            util.atomic_write(path, json.dumps(bundle, ensure_ascii=True, indent=2, default=str) + "\n")
        written[fmt] = path
    return written


# ---------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------
def _graph_node_id(bucket: str, etype: str, val: str) -> str:
    digest = hashlib.sha1(f"{bucket}\x00{etype}\x00{val}".encode("utf-8", "replace")).hexdigest()[:16]
    bucket_part = util.slugify(bucket, maxlen=24, default="global")
    type_part = util.slugify(etype, maxlen=20, default="other")
    return f"ent:{bucket_part}:{type_part}:{digest}"


def _graph_case_id(name: str) -> str:
    digest = hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:8]
    return f"case:{util.slugify(name, maxlen=40, default='case')}:{digest}"


def _build_graph_data(entities: Any, cases: Any) -> dict[str, Any]:
    """Build the JSON-safe graph payload (bounded nodes, unique ids, deduped links)."""
    entity_rows = _normalize_entities(entities)
    total_entities = len(entity_rows)

    indexed = list(enumerate(entity_rows))
    if any(row["ts"] for row in entity_rows):
        indexed.sort(key=lambda pair: pair[1]["ts"] or "", reverse=True)
    elif any(row["id"] is not None for row in entity_rows):
        indexed.sort(key=lambda pair: _safe_int(pair[1].get("id"), 0), reverse=True)

    case_entries: list[tuple[str, str]] = []
    seen_cases: set[str] = set()
    if cases is not None:
        for item in _as_list(cases):
            if item is None:
                continue
            if isinstance(item, (str, bytes)):
                name = _one_line(item)
                created = ""
            else:
                name = _one_line(_pick(item, "name", "case_name", "case", default=""))
                created = _one_line(_pick(item, "created_at", "created", "ts", default=""))
            if not name or name in seen_cases:
                continue
            seen_cases.add(name)
            case_entries.append((name, created))
    else:
        for _, row in indexed:
            name = row["case_name"]
            if name and name not in seen_cases:
                seen_cases.add(name)
                case_entries.append((name, ""))
    case_entries = case_entries[:_GRAPH_CASE_CAP]
    bucket_counts: Counter[str] = Counter(row["case_name"] for row in entity_rows if row["case_name"])

    case_nodes: list[dict[str, Any]] = []
    case_ids: dict[str, str] = {}
    for name, created in case_entries:
        node_id = _graph_case_id(name)
        case_ids[name] = node_id
        meta = f"CASE :: {name} | created: {created or 'n/a'} | entities: {bucket_counts.get(name, 0)}"
        case_nodes.append({
            "id": node_id,
            "label": util.truncate(name.upper(), 32) or "CASE",
            "group": "case",
            "kind": "case",
            "r": 9,
            "color": "#7c3aed",
            "meta": util.truncate(meta, 500),
        })

    entity_budget = max(0, _GRAPH_NODE_CAP - 1 - len(case_nodes))
    entity_nodes: list[dict[str, Any]] = []
    links: list[dict[str, str]] = []
    seen_links: set[tuple[str, str, str]] = set()
    seen_keys: dict[tuple[str, str, str], int] = {}

    def add_link(source: str, target: str, kind: str) -> None:
        key = (source, target, kind)
        if key not in seen_links:
            seen_links.add(key)
            links.append({"source": source, "target": target, "type": kind})

    for case_node in case_nodes:
        add_link("core", case_node["id"], "orbit")

    for _, row in indexed:
        if len(entity_nodes) >= entity_budget:
            break
        bucket = row["case_name"]
        etype = row["etype"]
        val = row["val"]
        dedupe = (bucket, etype.lower(), val)
        parent = case_ids.get(bucket, "core") if bucket else "core"
        existing = seen_keys.get(dedupe)
        if existing is not None:
            node = entity_nodes[existing]
            src = row["src"]
            if src and src not in node["meta"]:
                node["meta"] = util.truncate(node["meta"] + f" | src: {src}", 500)
            add_link(parent, node["id"], "moon")
            continue
        node_id = _graph_node_id(bucket or "global", etype, val)
        label = util.truncate(_one_line(val), _GRAPH_LABEL_LEN) or etype
        meta_bits = [f"[{etype.upper()}] {_one_line(val)}", f"src: {row['src']}", f"conf: {row['confidence']}"]
        if bucket:
            meta_bits.append(f"case: {bucket}")
        if row["ts"]:
            meta_bits.append(f"ts: {row['ts']}")
        node = {
            "id": node_id,
            "label": label,
            "group": etype.lower(),
            "kind": "entity",
            "r": 5,
            "color": _entity_color(etype),
            "meta": util.truncate(" | ".join(meta_bits), 500),
        }
        seen_keys[dedupe] = len(entity_nodes)
        entity_nodes.append(node)
        add_link(parent, node_id, "moon")

    unique_total = len({(row["case_name"], row["etype"].lower(), row["val"]) for row in entity_rows})
    core_node = {
        "id": "core",
        "label": "JIHĀZ · CORE",
        "group": "sun",
        "kind": "sun",
        "r": 16,
        "color": "#a855f7",
        "meta": util.truncate(
            f"JIHĀZ CENTRAL NEXUS | showing {len(entity_nodes)} entity node(s) of {total_entities} "
            f"row(s) | case nodes: {len(case_nodes)}",
            500,
        ),
    }
    return {
        "generated_at": util.utc_iso(),
        "version": __version__,
        "nodes": [core_node] + case_nodes + entity_nodes,
        "links": links,
        "empty": not entity_nodes and not case_nodes,
        "truncated": len(entity_nodes) < unique_total,
        "total_entities": total_entities,
        "shown_entities": len(entity_nodes),
        "node_cap": _GRAPH_NODE_CAP,
    }


_GRAPH_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>JIHĀZ — Tactical Nexus</title>
<style>
  html, body { margin: 0; padding: 0; width: 100%; height: 100%; overflow: hidden;
    background: #04030a; color: #f2ecff;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  #graph { position: fixed; inset: 0; display: block; width: 100%; height: 100%; cursor: crosshair; }
  #hud { position: fixed; top: 16px; left: 16px; max-width: min(580px, calc(100vw - 48px));
    background: rgba(9, 5, 18, 0.92); border: 1px solid #7c3aed; border-left: 4px solid #a855f7;
    padding: 12px 16px; z-index: 10; pointer-events: none;
    box-shadow: 0 0 24px rgba(168, 85, 247, 0.25); }
  #hud h1 { margin: 0 0 6px; font-size: 13px; letter-spacing: 2px; color: #c084fc; }
  .legend { font-size: 10px; color: #bfb3d9; letter-spacing: 1px; }
  .legend .sun { color: #a855f7; }
  .legend .case { color: #8b5cf6; }
  .legend .ent { color: #f5f3ff; }
  .legend .alert { color: #e879f9; }
  #stats { font-size: 10px; color: #9b8fb5; margin-top: 6px; letter-spacing: 1px; }
  #info { font-size: 12px; color: #f2ecff; margin-top: 8px; padding-top: 8px;
    border-top: 1px solid #3b0764; word-break: break-word; max-height: 34vh; overflow: hidden; }
  noscript { position: fixed; inset: 0; display: flex; align-items: center; justify-content: center;
    color: #c084fc; background: #04030a; z-index: 20; }
</style>
</head>
<body>
<div id="hud">
  <h1>JIHĀZ AL-ISTIKHBĀRĀT · TACTICAL NEXUS</h1>
  <div class="legend">
    <span class="sun">■ CORE</span> &nbsp; <span class="case">◆ CASE</span> &nbsp;
    <span class="ent">● ENTITY</span> &nbsp; <span class="alert">▲ ALERT</span>
  </div>
  <div id="stats">LOADING…</div>
  <div id="info">STANDBY · DRAG NODES · SCROLL ZOOM · HOVER LOCK</div>
</div>
<noscript>JIHĀZ TACTICAL NEXUS REQUIRES JAVASCRIPT</noscript>
<canvas id="graph"></canvas>
<script>
(function () {
  "use strict";
  const DATA = __GRAPH_DATA__;
  const ALERT_GROUPS = { breach: 1, cve: 1, onion: 1, wallet: 1, tx: 1 };
  const canvas = document.getElementById("graph");
  const ctx = canvas.getContext("2d");
  const info = document.getElementById("info");
  const stats = document.getElementById("stats");
  if (!ctx) { return; }
  const nodes = [];
  const byId = Object.create(null);
  (DATA.nodes || []).forEach(function (raw) {
    const id = String(raw.id);
    if (byId[id]) { return; }
    const color = /^#[0-9a-fA-F]{6}$/.test(String(raw.color)) ? String(raw.color) : "#f5f3ff";
    const node = {
      id: id,
      label: String(raw.label == null ? "" : raw.label).slice(0, 44),
      group: String(raw.group == null ? "other" : raw.group),
      kind: String(raw.kind == null ? "entity" : raw.kind),
      color: color,
      r: Math.max(3, Math.min(24, Number(raw.r) || 5)),
      meta: String(raw.meta == null ? "" : raw.meta),
      x: 0, y: 0, vx: 0, vy: 0
    };
    byId[id] = node;
    nodes.push(node);
  });
  const links = [];
  const seenLinks = Object.create(null);
  (DATA.links || []).forEach(function (raw) {
    const s = byId[String(raw.source)];
    const t = byId[String(raw.target)];
    if (!s || !t || s === t) { return; }
    const type = String(raw.type || "moon");
    const key = s.id + ">" + t.id + ":" + type;
    if (seenLinks[key]) { return; }
    seenLinks[key] = true;
    links.push({ s: s, t: t, type: type });
  });
  let W = 1, H = 1, dpr = 1;
  function resize() {
    dpr = Math.min(2, window.devicePixelRatio || 1);
    W = Math.max(1, canvas.clientWidth || window.innerWidth || 1);
    H = Math.max(1, canvas.clientHeight || window.innerHeight || 1);
    canvas.width = Math.max(1, Math.round(W * dpr));
    canvas.height = Math.max(1, Math.round(H * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  resize();
  nodes.forEach(function (n, i) {
    const a = i * 2.39996;
    let dist;
    if (n.kind === "sun") { dist = 0; }
    else if (n.kind === "case") { dist = 170 + (i % 4) * 24; }
    else { dist = 285 + (i % 8) * 30; }
    n.x = W / 2 + Math.cos(a) * dist;
    n.y = H / 2 + Math.sin(a) * dist;
  });
  const cam = { x: 0, y: 0, z: 1 };
  let drag = null, pan = null, hover = null, sweep = 0;
  function toWorld(sx, sy) {
    return {
      x: (sx - W / 2) / cam.z + W / 2 - cam.x,
      y: (sy - H / 2) / cam.z + H / 2 - cam.y
    };
  }
  function pointer(e) {
    const rect = canvas.getBoundingClientRect();
    return { x: e.clientX - rect.left, y: e.clientY - rect.top };
  }
  function pick(p) {
    let best = null, bestD = Infinity;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      const d = Math.hypot(n.x - p.x, n.y - p.y);
      if (d <= n.r + 8 / cam.z && d < bestD) { best = n; bestD = d; }
    }
    return best;
  }
  function showInfo(node) {
    if (node) {
      info.textContent = "LOCK :: " + node.meta;
      info.style.color = "#c084fc";
    } else {
      info.textContent = "STANDBY · DRAG NODES · SCROLL ZOOM · HOVER LOCK";
      info.style.color = "#f2ecff";
    }
  }
  canvas.addEventListener("mousedown", function (e) {
    const p = pointer(e);
    drag = pick(toWorld(p.x, p.y));
    if (!drag) { pan = { x: e.clientX, y: e.clientY }; }
  });
  window.addEventListener("mouseup", function () { drag = null; pan = null; });
  window.addEventListener("mousemove", function (e) {
    const p = pointer(e);
    if (drag) {
      const w = toWorld(p.x, p.y);
      drag.x = w.x; drag.y = w.y; drag.vx = 0; drag.vy = 0;
    } else if (pan) {
      cam.x += (e.clientX - pan.x) / cam.z;
      cam.y += (e.clientY - pan.y) / cam.z;
      pan = { x: e.clientX, y: e.clientY };
    }
    hover = pick(toWorld(p.x, p.y));
    showInfo(drag || hover);
  });
  canvas.addEventListener("mouseleave", function () {
    if (!drag) { hover = null; showInfo(null); }
  });
  canvas.addEventListener("wheel", function (e) {
    e.preventDefault();
    cam.z = Math.max(0.25, Math.min(3.5, cam.z * (e.deltaY < 0 ? 1.1 : 0.9)));
  }, { passive: false });
  function physics() {
    sweep = (sweep + 0.008) % (Math.PI * 2);
    const core = byId["core"];
    if (core && drag !== core) {
      core.x += (W / 2 - core.x) * 0.12;
      core.y += (H / 2 - core.y) * 0.12;
      core.vx = 0; core.vy = 0;
    }
    if (nodes.length <= 320) {
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          let dx = b.x - a.x, dy = b.y - a.y;
          const d = Math.hypot(dx, dy) || 1;
          if (d < 180) {
            const f = (180 - d) * 0.014;
            dx /= d; dy /= d;
            if (a !== drag && a !== core) { a.vx -= dx * f; a.vy -= dy * f; }
            if (b !== drag && b !== core) { b.vx += dx * f; b.vy += dy * f; }
          }
        }
      }
    }
    for (let i = 0; i < links.length; i++) {
      const l = links[i];
      const rest = l.type === "orbit" ? 175 : 95;
      let dx = l.t.x - l.s.x, dy = l.t.y - l.s.y;
      const d = Math.hypot(dx, dy) || 1;
      const f = (d - rest) * 0.025;
      dx /= d; dy /= d;
      if (l.s !== drag && l.s !== core) { l.s.vx += dx * f; l.s.vy += dy * f; }
      if (l.t !== drag && l.t !== core) {
        l.t.vx -= dx * f; l.t.vy -= dy * f;
        l.t.vx += -dy * 0.05; l.t.vy += dx * 0.05;
      }
    }
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n === drag || n === core) { continue; }
      n.vx *= 0.85; n.vy *= 0.85;
      const speed = Math.hypot(n.vx, n.vy);
      if (speed > 6) { n.vx = n.vx / speed * 6; n.vy = n.vy / speed * 6; }
      n.x += n.vx; n.y += n.vy;
    }
  }
  function draw() {
    physics();
    ctx.fillStyle = "#04030a";
    ctx.fillRect(0, 0, W, H);
    ctx.strokeStyle = "rgba(168, 85, 247, 0.05)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let gx = 0; gx < W; gx += 60) { ctx.moveTo(gx, 0); ctx.lineTo(gx, H); }
    for (let gy = 0; gy < H; gy += 60) { ctx.moveTo(0, gy); ctx.lineTo(W, gy); }
    ctx.stroke();
    ctx.save();
    ctx.translate(W / 2, H / 2);
    ctx.scale(cam.z, cam.z);
    ctx.translate(-W / 2 + cam.x, -H / 2 + cam.y);
    const radii = [175, 270, 370];
    for (let i = 0; i < radii.length; i++) {
      ctx.beginPath();
      ctx.arc(W / 2, H / 2, radii[i], 0, Math.PI * 2);
      ctx.strokeStyle = i === 0 ? "rgba(168, 85, 247, 0.28)" : "rgba(168, 85, 247, 0.10)";
      if (i === 1) { ctx.setLineDash([4, 6]); } else { ctx.setLineDash([]); }
      ctx.stroke();
    }
    ctx.setLineDash([]);
    ctx.beginPath();
    ctx.moveTo(W / 2, H / 2);
    ctx.lineTo(W / 2 + Math.cos(sweep) * 430, H / 2 + Math.sin(sweep) * 430);
    ctx.strokeStyle = "rgba(168, 85, 247, 0.22)";
    ctx.lineWidth = 1.5;
    ctx.stroke();
    const active = Object.create(null);
    const focus = drag || hover;
    if (focus) {
      active[focus.id] = true;
      for (let i = 0; i < links.length; i++) {
        const l = links[i];
        if (l.s === focus) { active[l.t.id] = true; }
        if (l.t === focus) { active[l.s.id] = true; }
      }
    }
    for (let i = 0; i < links.length; i++) {
      const l = links[i];
      const hi = !focus || (active[l.s.id] && active[l.t.id]);
      ctx.beginPath();
      ctx.moveTo(l.s.x, l.s.y);
      ctx.lineTo(l.t.x, l.t.y);
      ctx.strokeStyle = hi
        ? (l.type === "orbit" ? "rgba(168, 85, 247, 0.6)" : "rgba(236, 231, 248, 0.26)")
        : "rgba(255, 255, 255, 0.03)";
      ctx.lineWidth = hi ? 1.2 : 0.6;
      ctx.stroke();
    }
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      const hi = !focus || !!active[n.id];
      const alert = !!ALERT_GROUPS[n.group];
      const col = hi ? n.color : "rgba(120, 110, 140, 0.2)";
      ctx.save();
      ctx.translate(n.x, n.y);
      ctx.fillStyle = col;
      if (hi) {
        ctx.shadowColor = n.kind === "entity" ? n.color : "#a855f7";
        ctx.shadowBlur = n.kind === "sun" ? 26 : 10;
      }
      if (n.kind === "sun") {
        ctx.rotate(Math.PI / 4);
        ctx.fillRect(-10, -10, 20, 20);
        ctx.rotate(-Math.PI / 4);
        ctx.strokeStyle = "#a855f7";
        ctx.lineWidth = 1.5;
        ctx.strokeRect(-18, -18, 36, 36);
      } else if (n.kind === "case") {
        ctx.rotate(Math.PI / 4);
        ctx.fillRect(-6, -6, 12, 12);
      } else if (alert) {
        ctx.beginPath();
        ctx.moveTo(0, -7);
        ctx.lineTo(6, 5);
        ctx.lineTo(-6, 5);
        ctx.closePath();
        ctx.fill();
      } else {
        ctx.beginPath();
        ctx.arc(0, 0, 3.5, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.shadowBlur = 0;
      if (focus === n) {
        ctx.strokeStyle = "#a855f7";
        ctx.lineWidth = 1.2;
        ctx.strokeRect(-12, -12, 24, 24);
      }
      ctx.restore();
      if (hi || cam.z > 1.2) {
        ctx.fillStyle = hi ? (n.kind === "sun" ? "#c084fc" : "#f5f3ff") : "rgba(150, 140, 170, 0.2)";
        ctx.font = (n.kind === "sun" ? "bold 11px " : "10px ") + "monospace";
        ctx.fillText(n.label, n.x + n.r + 7, n.y + 3);
      }
    }
    ctx.restore();
    if (DATA.empty) {
      ctx.textAlign = "center";
      ctx.fillStyle = "rgba(192, 132, 252, 0.8)";
      ctx.font = "12px monospace";
      ctx.fillText("NO TELEMETRY — RUN A MODULE TO POPULATE THE NEXUS", W / 2, H / 2 + 78);
      ctx.textAlign = "left";
    }
    requestAnimationFrame(draw);
  }
  window.addEventListener("resize", resize);
  let statLine = "NODES " + nodes.length + " · LINKS " + links.length + " · ENTITIES " +
    (DATA.shown_entities == null ? 0 : DATA.shown_entities) + "/" +
    (DATA.total_entities == null ? 0 : DATA.total_entities);
  if (DATA.truncated) { statLine += " · SHOWING LATEST ONLY"; }
  stats.textContent = statLine;
  draw();
})();
</script>
</body>
</html>
"""


def write_graph(base_dir: Any, entities: Any, cases: Any = None) -> Path:
    """Write ``<base_dir>/GRAPH.html`` (always a valid page, even with no data).

    Nodes are capped at ~600, prioritizing the latest entities by timestamp
    (or id when timestamps are absent).  Case nodes come from ``cases`` when
    provided, otherwise from entity ``case_name`` values.  All values are
    embedded with :func:`jihaz.util.json_for_script`; the page never uses
    ``innerHTML`` and renders labels/info through canvas text / ``textContent``.
    """
    data = _build_graph_data(entities, cases)
    html_text = _GRAPH_TEMPLATE.replace("__GRAPH_DATA__", util.json_for_script(data))
    target = Path(base_dir).expanduser() / "GRAPH.html"
    util.atomic_write(target, html_text)
    return target
