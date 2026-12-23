"""Offline graph/link-analysis helpers for JIHĀZ cases (standard library only).

Public API
----------
* :func:`build_graph` -- JSON-safe nodes/links from stored entity rows and
  optional case rows, bounded by node/edge caps.
* :func:`graph_stats` -- counts, connected components, top-degree nodes,
  isolated entities, entity-type counts and cross-case links, plus plain-text
  ``sections``.
* :func:`shortest_path` -- BFS over the graph, returning path node dicts.
* :func:`timeline` -- chronological plain-text entity timeline.
* :func:`co_occurrence` -- cross-case entity values and co-occurring/co-sourced
  entity-value pairs.
* :func:`neighbors` -- adjacent nodes for one entity/case node.

The module is deliberately pure: it reads only its arguments, performs no
filesystem or network I/O, never mutates its inputs, and returns deterministic
results regardless of input row order.  Malformed, missing or non-mapping rows
are ignored instead of raising.  All human-readable lines are single-line plain
text of at most :data:`MAX_LINE` characters with markup neutralised.

Node identity
-------------
Entity nodes are deduplicated by ``(etype.casefold(), val.casefold())`` and case
nodes by exact case name.  Ids are derived only from those keys (SHA-1 based),
so they are unique and stable across calls; a case node and every entity node
always have different ids because of the ``case:`` / ``ent:`` prefixes.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import Counter, deque
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "MAX_NODES",
    "MAX_EDGES",
    "MAX_LINE",
    "MAX_PATH_NODES",
    "SECTION_NAMES",
    "build_graph",
    "graph_stats",
    "shortest_path",
    "timeline",
    "co_occurrence",
    "neighbors",
]

#: Default node budget for :func:`build_graph` (case + entity nodes).
MAX_NODES = 2000
#: Default link budget for :func:`build_graph`.
MAX_EDGES = 10000
#: Hard limit for one human-readable section line.
MAX_LINE = 130
#: Maximum number of nodes (and edges + 1) a :func:`shortest_path` may return.
MAX_PATH_NODES = 200
#: Section names always present in :func:`graph_stats` output.
SECTION_NAMES = (
    "SUMMARY",
    "COMPONENTS",
    "TOP DEGREE",
    "ISOLATED ENTITIES",
    "ENTITY TYPES",
    "CROSS-CASE",
)

_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
_CASE_OVERLAP_LIMIT = 20
_SECTION_ITEM_LIMIT = 20
_PAIR_SCAN_CAP = 200_000

_ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SPACE_RE = re.compile(r"\s+")
_MARKUP_RE = re.compile(r"<[^>]{0,200}>")
_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


# ---------------------------------------------------------------------------
# Small text/coercion helpers
# ---------------------------------------------------------------------------
def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _truncate(text: str, maxlen: int) -> str:
    if maxlen <= 0:
        return ""
    if len(text) <= maxlen:
        return text
    if maxlen == 1:
        return text[:1]
    return text[: maxlen - 1] + "…"


def _raw_line(value: Any, maxlen: int | None = None) -> str:
    """Single-line identity text: ANSI/control removed, whitespace collapsed."""
    text = _ANSI_RE.sub("", _as_text(value))
    text = _CONTROL_RE.sub(" ", text)
    text = _SPACE_RE.sub(" ", text).strip()
    if maxlen is not None:
        text = _truncate(text, maxlen)
    return text


def _plain(value: Any, maxlen: int | None = MAX_LINE) -> str:
    """Single-line display text: markup neutralised, whitespace collapsed."""
    text = _raw_line(value)
    text = _MARKUP_RE.sub(" ", text)
    text = text.replace("<", " ").replace(">", " ")
    text = _SPACE_RE.sub(" ", text).strip()
    if maxlen is not None:
        text = _truncate(text, maxlen)
    return text


def _fit(value: Any, maxlen: int = MAX_LINE) -> str:
    """One section line: plain text, never longer than ``maxlen``."""
    return _plain(value, maxlen)


def _slug(value: Any, maxlen: int = 32, default: str = "item") -> str:
    text = _raw_line(value)
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    text = _SLUG_RE.sub("_", text)
    text = re.sub(r"_+", "_", text).strip("._-")
    if len(text) > maxlen:
        text = text[:maxlen].rstrip("._-")
    return text or default


def _coerce_nonneg(value: Any, default: int) -> int:
    if value is None:
        return int(default)
    try:
        number = int(value)
    except (TypeError, ValueError):
        return int(default)
    return max(0, number)


def _coerce_min_cases(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 2
    return max(1, number)


def _pick(item: Any, *names: str, default: Any = "") -> Any:
    """Read the first present, non-None field from a mapping or an object."""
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


def _iter_rows(entities: Any) -> list[Any]:
    """Treat a single entity row as one item, a string as no rows."""
    if entities is None:
        return []
    if isinstance(entities, Mapping):
        return [entities]
    if isinstance(entities, (str, bytes)):
        return []
    try:
        return list(entities)
    except TypeError:
        return [entities]


def _iter_cases(cases: Any) -> list[Any]:
    """Like :func:`_iter_rows`, but a lone string is one case name."""
    if cases is None:
        return []
    if isinstance(cases, (str, bytes)):
        return [cases]
    if isinstance(cases, Mapping):
        return [cases]
    try:
        return list(cases)
    except TypeError:
        return [cases]


# ---------------------------------------------------------------------------
# Normalisation and grouping
# ---------------------------------------------------------------------------
def _normalize_entity(item: Any) -> dict[str, str] | None:
    """Return a uniform entity row, or None when it has no usable value."""
    if item is None:
        return None
    etype = _raw_line(_pick(item, "etype", "type", default=""), 80).lower() or "other"
    value = _raw_line(_pick(item, "val", "value", "entity", default=""))
    if not value:
        return None
    confidence = _raw_line(_pick(item, "confidence", "conf", default=""), 20).lower()
    if confidence not in _CONFIDENCE_RANK:
        confidence = "medium"
    return {
        "case_name": _raw_line(_pick(item, "case_name", "case", default="")),
        "etype": etype,
        "value": value,
        "src": _raw_line(_pick(item, "src", "source", default=""), 160) or "unknown",
        "confidence": confidence,
        "ts": _raw_line(_pick(item, "ts", "timestamp", default=""), 80),
    }


def _row_sort_key(row: Mapping[str, str]) -> tuple[str, ...]:
    return (
        row["etype"],
        row["value"].casefold(),
        row["value"],
        row["case_name"],
        row["src"],
        row["ts"],
        row["confidence"],
    )


def _normalized_rows(entities: Any) -> list[dict[str, str]]:
    rows = [row for row in (_normalize_entity(item) for item in _iter_rows(entities)) if row]
    rows.sort(key=_row_sort_key)
    return rows


def _normalize_cases(cases: Any) -> list[dict[str, str]]:
    entries: dict[str, dict[str, str]] = {}
    for item in _iter_cases(cases):
        if item is None:
            continue
        if isinstance(item, (str, bytes)):
            name = _raw_line(item)
            created = ""
        else:
            name = _raw_line(_pick(item, "name", "case_name", "case", default=""))
            created = _raw_line(_pick(item, "created_at", "created", "ts", default=""), 80)
        if not name:
            continue
        entry = entries.get(name)
        if entry is None:
            entries[name] = {"name": name, "created_at": created}
        elif created and not entry["created_at"]:
            entry["created_at"] = created
    return [entries[name] for name in sorted(entries, key=lambda name: (name.casefold(), name))]


def _sorted_names(values: Any) -> list[str]:
    return sorted(values, key=lambda value: (value.casefold(), value))


def _group_rows(rows: list[dict[str, str]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Aggregate sorted entity rows by ``(etype, val.casefold())``."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        key = (row["etype"], row["value"].casefold())
        group = groups.get(key)
        if group is None:
            group = {
                "key": key,
                "etype": row["etype"],
                "value": row["value"],
                "count": 0,
                "cases": set(),
                "sources": set(),
                "by_case": Counter(),
                "by_case_src": Counter(),
                "confidence": "",
                "ts": "",
            }
            groups[key] = group
        group["count"] += 1
        group["sources"].add(row["src"])
        case_name = row["case_name"]
        if case_name:
            group["cases"].add(case_name)
            group["by_case"][case_name] += 1
            group["by_case_src"][(case_name, row["src"])] += 1
        if _CONFIDENCE_RANK.get(row["confidence"], 0) > _CONFIDENCE_RANK.get(
            group["confidence"], 0
        ):
            group["confidence"] = row["confidence"]
        if row["ts"] and row["ts"] > group["ts"]:
            group["ts"] = row["ts"]
    return groups


def _group_node_key(group: Mapping[str, Any]) -> tuple[Any, ...]:
    return (-group["count"], group["etype"], group["key"][1], group["value"])


def _group_pair_key(group: Mapping[str, Any]) -> tuple[str, ...]:
    return (group["etype"], group["key"][1], group["value"])


# ---------------------------------------------------------------------------
# Stable ids
# ---------------------------------------------------------------------------
def _case_id(name: str) -> str:
    digest = hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:12]
    return f"case:{_slug(name, 32, 'case')}:{digest}"


def _entity_id(etype: str, value: str) -> str:
    raw = f"{etype}\x00{value.casefold()}"
    digest = hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]
    return f"ent:{_slug(etype, 20, 'other')}:{digest}"


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------
def _build_graph(
    entities: Any,
    cases: Any = None,
    *,
    max_nodes: Any = None,
    max_edges: Any = None,
) -> dict[str, Any]:
    node_cap = _coerce_nonneg(max_nodes, MAX_NODES)
    edge_cap = _coerce_nonneg(max_edges, MAX_EDGES)

    rows = _normalized_rows(entities)
    groups = _group_rows(rows)
    case_entries = _normalize_cases(cases)
    case_meta = {entry["name"]: entry["created_at"] for entry in case_entries}

    case_counts: Counter[str] = Counter()
    for group in groups.values():
        for case_name, count in group["by_case"].items():
            case_counts[case_name] += count

    all_case_names = set(case_meta) | set(case_counts)
    case_names_sorted = _sorted_names(all_case_names)
    case_names_shown = case_names_sorted[:node_cap]
    case_ids = {name: _case_id(name) for name in case_names_shown}

    entity_budget = max(0, node_cap - len(case_names_shown))
    ordered_groups = sorted(groups.values(), key=_group_node_key)
    shown_groups = ordered_groups[:entity_budget]

    case_nodes: list[dict[str, Any]] = []
    for name in case_names_shown:
        case_nodes.append({
            "id": case_ids[name],
            "label": _plain(name, 60) or "case",
            "kind": "case",
            "group": "case",
            "case_name": name,
            "created_at": case_meta.get(name, ""),
            "entity_count": int(case_counts.get(name, 0)),
            "degree": 0,
        })

    entity_ids: dict[tuple[str, str], str] = {}
    entity_nodes: list[dict[str, Any]] = []
    for group in shown_groups:
        node_id = _entity_id(group["etype"], group["value"])
        entity_ids[group["key"]] = node_id
        entity_nodes.append({
            "id": node_id,
            "label": _plain(group["value"], 48) or group["etype"],
            "kind": "entity",
            "group": group["etype"],
            "etype": group["etype"],
            "value": group["value"],
            "cases": _sorted_names(group["cases"]),
            "sources": _sorted_names(group["sources"]),
            "count": int(group["count"]),
            "confidence": group["confidence"] or "medium",
            "ts": group["ts"],
            "degree": 0,
        })

    case_to_groups: dict[str, list[dict[str, Any]]] = {}
    for group in shown_groups:
        for case_name in group["cases"]:
            if case_name in case_ids:
                case_to_groups.setdefault(case_name, []).append(group)
    for group_list in case_to_groups.values():
        group_list.sort(key=_group_pair_key)

    attribution_planned = sum(len(group_list) for group_list in case_to_groups.values())
    co_planned = sum(
        len(group_list) * (len(group_list) - 1) // 2
        for group_list in case_to_groups.values()
    )

    links: list[dict[str, Any]] = []
    seen_links: set[tuple[str, str, str, str]] = set()

    def add_link(
        source: str,
        target: str,
        kind: str,
        *,
        case_name: str = "",
        weight: int = 1,
        directed: bool = False,
    ) -> bool:
        if len(links) >= edge_cap:
            return False
        key = (source, target, kind, case_name)
        if key in seen_links:
            return True
        seen_links.add(key)
        link: dict[str, Any] = {
            "source": source,
            "target": target,
            "type": kind,
            "directed": bool(directed),
            "weight": int(weight),
        }
        if case_name:
            link["case"] = case_name
        links.append(link)
        return True

    ordered_case_names = sorted(case_to_groups, key=lambda name: (name.casefold(), name))

    # Attribution edges come first so a tight edge cap still preserves case
    # membership; co-occurrence edges then fill the remaining budget.
    capped = False
    for case_name in ordered_case_names:
        case_id = case_ids[case_name]
        for group in case_to_groups[case_name]:
            weight = int(group["by_case"].get(case_name, 1))
            if not add_link(
                case_id,
                entity_ids[group["key"]],
                "attribution",
                case_name=case_name,
                weight=weight,
                directed=True,
            ):
                capped = True
                break
        if capped:
            break

    if not capped:
        for case_name in ordered_case_names:
            group_list = case_to_groups[case_name]
            if len(group_list) < 2:
                continue
            for index in range(len(group_list) - 1):
                if capped:
                    break
                left = entity_ids[group_list[index]["key"]]
                for other in group_list[index + 1:]:
                    if not add_link(
                        left,
                        entity_ids[other["key"]],
                        "co_occurrence",
                        case_name=case_name,
                        weight=1,
                    ):
                        capped = True
                        break
            if capped:
                break

    nodes = case_nodes + entity_nodes
    nodes_by_id = {node["id"]: node for node in nodes}
    for link in links:
        source_node = nodes_by_id.get(link["source"])
        target_node = nodes_by_id.get(link["target"])
        if source_node is not None:
            source_node["degree"] += 1
        if target_node is not None and target_node is not source_node:
            target_node["degree"] += 1

    total_possible_nodes = len(groups) + len(all_case_names)
    truncated_nodes = max(0, total_possible_nodes - len(nodes))
    truncated_links = max(0, attribution_planned + co_planned - len(links))

    counts = {
        "entities": len(groups),
        "entity_rows": len(rows),
        "cases": len(all_case_names),
        "nodes": len(nodes),
        "links": len(links),
        "case_nodes": len(case_nodes),
        "entity_nodes": len(entity_nodes),
        "truncated_nodes": truncated_nodes,
        "truncated_links": truncated_links,
    }
    return {
        "nodes": nodes,
        "links": links,
        "counts": counts,
        "truncated": bool(truncated_nodes or truncated_links),
        "caps": {"nodes": node_cap, "edges": edge_cap},
        "empty": not nodes,
    }


def build_graph(
    entities: Any,
    cases: Any = None,
    *,
    max_nodes: Any = None,
    max_edges: Any = None,
) -> dict[str, Any]:
    """Build a bounded, JSON-safe link-analysis graph from stored rows.

    Args:
        entities: Iterable of entity rows (``case_name``/``etype``/``val``/
            ``src``/``confidence``/``ts``, mapped or attribute objects) or
            mappings using ``case``/``type``/``value``/``source`` aliases.
        cases: Optional case rows (``name`` and ``created_at``; plain strings
            are case names).  Case nodes are the union of these and every
            ``case_name`` seen on entities.
        max_nodes: Optional override of :data:`MAX_NODES`.
        max_edges: Optional override of :data:`MAX_EDGES`.

    Returns:
        ``{"nodes": [...], "links": [...], "counts": {...}, "truncated": bool,
        "caps": {"nodes": int, "edges": int}, "empty": bool}``.

        Nodes are ``kind="case"`` (``case_name``, ``created_at``,
        ``entity_count``) or ``kind="entity"`` (``etype``, ``value``, ``cases``,
        ``sources``, ``count``, ``confidence``, ``ts``); every node has
        ``id``, ``label``, ``group`` and undirected ``degree``.

        Links are ``type="attribution"`` (directed ``case -> entity``, with
        ``case`` and ``weight`` = rows in that case) or
        ``type="co_occurrence"`` (undirected, entity pairs appearing in the
        same case, with ``case`` and ``weight=1``).  Links are deduplicated by
        ``(source, target, type, case)``.

        ``counts`` holds total entity values (``entities``), entity rows,
        cases and shown node/link counts, plus ``truncated_nodes`` and
        ``truncated_links`` (how many nodes/links were omitted by the caps).
    """
    return _build_graph(
        entities,
        cases,
        max_nodes=max_nodes,
        max_edges=max_edges,
    )


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------
def _degree_key(node: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        -int(node.get("degree", 0)),
        node["kind"],
        str(node.get("etype", "")),
        node["label"].casefold(),
        node["id"],
    )


def graph_stats(entities: Any, cases: Any = None) -> dict[str, Any]:
    """Compute link-analysis statistics and plain-text report sections.

    Returns a dict with:

    * ``counts`` (same schema as :func:`build_graph`) plus ``nodes`` and
      ``links`` integer aliases and ``node_counts``/``link_counts`` breakdowns;
    * ``components`` = ``{"count", "sizes" (sorted descending), "largest",
      "largest_nodes"}``;
    * ``top_degree`` -- up to 10 linked nodes, highest degree first;
    * ``isolated_entities`` -- entity nodes with no incident link;
    * ``entity_types`` -- count per entity type, highest first;
    * ``cross_case_entities`` -- entity values present in two or more cases;
    * ``case_overlap`` -- up to :data:`_CASE_OVERLAP_LIMIT` pairs of cases that
      share entity values, with samples (``case_overlap_total`` has the total);
    * ``truncated`` -- true when the graph caps omitted nodes or links;
    * ``sections`` -- mapping of :data:`SECTION_NAMES` to plain-text lines
      (each at most :data:`MAX_LINE` characters).  Empty input yields empty
      lists in every section.

    Direction is ignored for connectivity and path purposes; a link connects
    its two endpoints.
    """
    graph = _build_graph(entities, cases)
    nodes = graph["nodes"]
    links = graph["links"]
    counts = graph["counts"]
    nodes_by_id = {node["id"]: node for node in nodes}

    adjacency: dict[str, set[str]] = {node["id"]: set() for node in nodes}
    for link in links:
        source_id = link["source"]
        target_id = link["target"]
        if source_id in adjacency and target_id in adjacency and source_id != target_id:
            adjacency[source_id].add(target_id)
            adjacency[target_id].add(source_id)

    components: list[list[str]] = []
    visited: set[str] = set()
    for start_id in sorted(adjacency):
        if start_id in visited:
            continue
        stack = [start_id]
        visited.add(start_id)
        members: list[str] = []
        while stack:
            current = stack.pop()
            members.append(current)
            for neighbor in sorted(adjacency[current]):
                if neighbor not in visited:
                    visited.add(neighbor)
                    stack.append(neighbor)
        components.append(sorted(members))
    sizes = sorted((len(members) for members in components), reverse=True)
    largest_size = sizes[0] if sizes else 0
    largest_nodes: list[str] = []
    for members in components:
        if len(members) == largest_size:
            largest_nodes = members
            break
    component_info = {
        "count": len(components),
        "sizes": sizes,
        "largest": largest_size,
        "largest_nodes": largest_nodes,
    }

    top_degree: list[dict[str, Any]] = []
    for node in sorted(nodes, key=_degree_key):
        degree = int(node.get("degree", 0))
        if degree <= 0:
            continue
        is_case = node["kind"] == "case"
        top_degree.append({
            "id": node["id"],
            "label": node["label"],
            "kind": node["kind"],
            "etype": "case" if is_case else node.get("etype", ""),
            "value": node.get("case_name", "") if is_case else node.get("value", ""),
            "degree": degree,
        })
        if len(top_degree) >= 10:
            break

    isolated_entities = sorted(
        (node for node in nodes if node["kind"] == "entity" and node.get("degree", 0) == 0),
        key=lambda node: (node["etype"], node["value"].casefold(), node["value"], node["id"]),
    )
    isolated = [
        {
            "id": node["id"],
            "label": node["label"],
            "etype": node["etype"],
            "value": node["value"],
        }
        for node in isolated_entities
    ]

    entity_nodes = sorted(
        (node for node in nodes if node["kind"] == "entity"),
        key=lambda node: (node["etype"], node["value"].casefold(), node["value"], node["id"]),
    )
    type_counter = Counter(node["etype"] for node in entity_nodes)
    entity_types = {
        etype: type_counter[etype]
        for etype in sorted(
            type_counter, key=lambda etype: (-type_counter[etype], etype.casefold(), etype)
        )
    }

    cross_case_entities: list[dict[str, Any]] = []
    for node in entity_nodes:
        cases_for_node = node.get("cases", [])
        if len(cases_for_node) < 2:
            continue
        cross_case_entities.append({
            "id": node["id"],
            "etype": node["etype"],
            "value": node["value"],
            "cases": list(cases_for_node),
            "case_count": len(cases_for_node),
        })
    cross_case_entities.sort(
        key=lambda item: (
            -item["case_count"],
            item["etype"],
            item["value"].casefold(),
            item["value"],
            item["id"],
        )
    )

    overlap_counts: Counter[tuple[str, str]] = Counter()
    overlap_samples: dict[tuple[str, str], list[dict[str, str]]] = {}
    for node in entity_nodes:
        cases_for_node = _sorted_names(node.get("cases", []))
        if len(cases_for_node) < 2:
            continue
        for left_index in range(len(cases_for_node) - 1):
            for right_index in range(left_index + 1, len(cases_for_node)):
                pair = (cases_for_node[left_index], cases_for_node[right_index])
                overlap_counts[pair] += 1
                samples = overlap_samples.setdefault(pair, [])
                if len(samples) < 5:
                    samples.append({"etype": node["etype"], "value": node["value"]})
    ordered_pairs = sorted(
        overlap_counts,
        key=lambda pair: (
            -overlap_counts[pair],
            pair[0].casefold(),
            pair[0],
            pair[1].casefold(),
            pair[1],
        ),
    )
    case_overlap = [
        {
            "case_a": pair[0],
            "case_b": pair[1],
            "shared_entities": int(overlap_counts[pair]),
            "shared": overlap_samples.get(pair, []),
        }
        for pair in ordered_pairs[:_CASE_OVERLAP_LIMIT]
    ]

    link_counter = Counter(link["type"] for link in links)
    link_counts = {
        kind: link_counter[kind]
        for kind in sorted(link_counter, key=lambda key: (-link_counter[key], key))
    }
    node_counts = {"case": counts["case_nodes"], "entity": counts["entity_nodes"]}

    sections: dict[str, list[str]] = {name: [] for name in SECTION_NAMES}

    def add_line(name: str, text: Any) -> None:
        line = _fit(text)
        if line:
            sections[name].append(line)

    if nodes:
        add_line(
            "SUMMARY",
            f"Nodes: {counts['nodes']} (case: {counts['case_nodes']}, "
            f"entity: {counts['entity_nodes']}); links: {counts['links']}",
        )
        add_line(
            "SUMMARY",
            f"Entity rows: {counts['entity_rows']}; unique entity values: "
            f"{counts['entities']}; cases: {counts['cases']}",
        )
        if link_counts:
            add_line(
                "SUMMARY",
                "Link types: "
                + ", ".join(f"{kind}={count}" for kind, count in link_counts.items()),
            )
        if graph["truncated"]:
            add_line(
                "SUMMARY",
                f"Truncated: {counts['truncated_nodes']} node(s) and "
                f"{counts['truncated_links']} link(s) omitted by caps "
                f"(nodes<={graph['caps']['nodes']}, edges<={graph['caps']['edges']}); "
                "statistics cover the shown graph only.",
            )

        add_line(
            "COMPONENTS",
            f"Connected components: {component_info['count']} "
            f"(largest: {component_info['largest']} node(s))",
        )
        shown_sizes = component_info["sizes"][:12]
        sizes_suffix = ""
        if len(component_info["sizes"]) > len(shown_sizes):
            sizes_suffix = f" (+{len(component_info['sizes']) - len(shown_sizes)} more)"
        add_line(
            "COMPONENTS",
            "Component sizes: " + ", ".join(str(size) for size in shown_sizes) + sizes_suffix,
        )
        if component_info["largest_nodes"]:
            labels = [
                f"{nodes_by_id[node_id]['label']} [{nodes_by_id[node_id]['kind']}]"
                for node_id in component_info["largest_nodes"][:4]
            ]
            add_line("COMPONENTS", "Largest component: " + "; ".join(labels))

        if top_degree:
            for item in top_degree:
                suffix = "(case)" if item["kind"] == "case" else f"({item['etype']})"
                add_line("TOP DEGREE", f"{item['label']} {suffix}: degree {item['degree']}")
        else:
            add_line("TOP DEGREE", "No links: every node has degree 0.")

        if isolated:
            add_line(
                "ISOLATED ENTITIES",
                f"Isolated entity nodes: {len(isolated)} with no incident links.",
            )
            for item in isolated[:_SECTION_ITEM_LIMIT]:
                add_line("ISOLATED ENTITIES", f"{item['etype']}: {item['value']}")
            if len(isolated) > _SECTION_ITEM_LIMIT:
                add_line(
                    "ISOLATED ENTITIES",
                    f"… {len(isolated) - _SECTION_ITEM_LIMIT} more isolated entity node(s) "
                    "not shown.",
                )
        else:
            add_line("ISOLATED ENTITIES", "No isolated entity nodes.")

        if entity_types:
            type_parts = [f"{etype}={count}" for etype, count in entity_types.items()]
            shown_parts = type_parts[:12]
            types_suffix = ""
            if len(type_parts) > len(shown_parts):
                types_suffix = f" (+{len(type_parts) - len(shown_parts)} more)"
            add_line("ENTITY TYPES", "Entity types: " + ", ".join(shown_parts) + types_suffix)
        else:
            add_line("ENTITY TYPES", "No entity nodes.")

        if cross_case_entities:
            add_line(
                "CROSS-CASE",
                f"Cross-case entity values: {len(cross_case_entities)}",
            )
            for item in cross_case_entities[:_SECTION_ITEM_LIMIT]:
                add_line(
                    "CROSS-CASE",
                    f"{item['etype']}: {item['value']} — cases: {', '.join(item['cases'])}",
                )
            if len(cross_case_entities) > _SECTION_ITEM_LIMIT:
                add_line(
                    "CROSS-CASE",
                    f"… {len(cross_case_entities) - _SECTION_ITEM_LIMIT} more cross-case "
                    "entity value(s) not shown.",
                )
        else:
            add_line("CROSS-CASE", "No entity values span multiple cases.")

        if case_overlap:
            add_line("CROSS-CASE", f"Case overlap pairs: {len(ordered_pairs)}")
            for item in case_overlap[:10]:
                add_line(
                    "CROSS-CASE",
                    f"{item['case_a']} / {item['case_b']}: "
                    f"{item['shared_entities']} shared entity value(s)",
                )
            if len(ordered_pairs) > 10:
                add_line(
                    "CROSS-CASE",
                    f"… {len(ordered_pairs) - 10} more case overlap pair(s) not shown.",
                )
        else:
            add_line("CROSS-CASE", "No case overlap (no entity value spans two cases).")

    return {
        "counts": counts,
        "nodes": counts["nodes"],
        "links": counts["links"],
        "node_counts": node_counts,
        "link_counts": link_counts,
        "components": component_info,
        "component_sizes": component_info["sizes"],
        "largest_component": component_info["largest"],
        "top_degree": top_degree,
        "isolated_entities": isolated,
        "entity_types": entity_types,
        "cross_case_entities": cross_case_entities,
        "case_overlap": case_overlap,
        "case_overlap_total": len(ordered_pairs),
        "truncated": graph["truncated"],
        "sections": sections,
    }


# ---------------------------------------------------------------------------
# Node lookup, paths and neighbors
# ---------------------------------------------------------------------------
def _resolve_node(nodes: list[dict[str, Any]], query: Any) -> dict[str, Any] | None:
    """Resolve an id, value/case name, or ``{etype, value}`` query to one node."""
    if query is None:
        return None

    if isinstance(query, (str, bytes)) or not isinstance(query, (Mapping, list, tuple)):
        if not isinstance(query, (str, bytes, int, float)):
            return None
        text = _raw_line(query)
        if not text:
            return None
        for node in nodes:
            if node["id"] == text:
                return node
        folded = text.casefold()
        matches = [
            node for node in nodes
            if node["kind"] == "entity" and node["value"].casefold() == folded
        ]
        if not matches:
            matches = [
                node for node in nodes
                if node["kind"] == "case" and node["case_name"].casefold() == folded
            ]
        if not matches:
            return None
        return min(matches, key=lambda node: node["id"])

    if isinstance(query, (list, tuple)):
        if len(query) != 2:
            return None
        query = {"etype": query[0], "value": query[1]}

    raw_id = _raw_line(_pick(query, "id", default=""))
    if raw_id:
        for node in nodes:
            if node["id"] == raw_id:
                return node
    etype = _raw_line(_pick(query, "etype", "type", default=""), 80).lower()
    value = _raw_line(_pick(query, "value", "val", "label", default=""))
    if value:
        folded = value.casefold()
        matches = [
            node for node in nodes
            if node["kind"] == "entity" and node["value"].casefold() == folded
            and (not etype or node["etype"] == etype)
        ]
        if matches:
            return min(matches, key=lambda node: node["id"])
    case_name = _raw_line(_pick(query, "case_name", "case", "name", default=""))
    if case_name:
        folded = case_name.casefold()
        matches = [
            node for node in nodes
            if node["kind"] == "case" and node["case_name"].casefold() == folded
        ]
        if matches:
            return min(matches, key=lambda node: node["id"])
    return None


def _neighbor_ids(graph: Mapping[str, Any]) -> dict[str, set[str]]:
    adjacency: dict[str, set[str]] = {node["id"]: set() for node in graph["nodes"]}
    for link in graph["links"]:
        source_id = link["source"]
        target_id = link["target"]
        if source_id in adjacency and target_id in adjacency and source_id != target_id:
            adjacency[source_id].add(target_id)
            adjacency[target_id].add(source_id)
    return adjacency


def shortest_path(
    entities: Any,
    start: Any,
    end: Any,
    cases: Any = None,
) -> list[dict[str, Any]] | None:
    """Return the shortest path between two graph nodes, or None.

    Nodes are matched by exact node id, by case-insensitive entity value (or
    case name), or by a mapping such as ``{"etype": "email", "value": "..."}``
    (``val``/``type`` aliases accepted).  A plain value matching several entity
    types resolves to the lexicographically smallest node id.

    Links are traversed as undirected; BFS returns the shortest path.  The path
    is a list of node dicts (start first, end last), or None when no node
    matches or no path exists.  Paths longer than :data:`MAX_PATH_NODES` nodes
    are treated as not found.  The search runs on the bounded graph from
    :func:`build_graph`.
    """
    graph = _build_graph(entities, cases)
    nodes = graph["nodes"]
    nodes_by_id = {node["id"]: node for node in nodes}
    start_node = _resolve_node(nodes, start)
    end_node = _resolve_node(nodes, end)
    if start_node is None or end_node is None:
        return None
    start_id = start_node["id"]
    end_id = end_node["id"]
    if start_id == end_id:
        return [dict(start_node)]

    adjacency = _neighbor_ids(graph)
    previous: dict[str, str | None] = {start_id: None}
    depth: dict[str, int] = {start_id: 0}
    queue: deque[str] = deque([start_id])
    found = False
    while queue:
        current = queue.popleft()
        if current == end_id:
            found = True
            break
        if depth[current] >= MAX_PATH_NODES - 1:
            continue
        for neighbor in sorted(adjacency.get(current, ())):
            if neighbor in previous:
                continue
            previous[neighbor] = current
            depth[neighbor] = depth[current] + 1
            queue.append(neighbor)
    if not found:
        return None

    path_ids: list[str] = []
    cursor: str | None = end_id
    while cursor is not None:
        path_ids.append(cursor)
        cursor = previous[cursor]
    path_ids.reverse()
    return [dict(nodes_by_id[node_id]) for node_id in path_ids if node_id in nodes_by_id]


def neighbors(
    entities: Any,
    node_query: Any,
    cases: Any = None,
    limit: Any = 50,
) -> list[dict[str, Any]]:
    """Return nodes adjacent to ``node_query``, with the connecting link.

    Each result has ``id``, ``label``, ``kind``, ``etype``, ``value``,
    ``relation`` (link type), ``direction`` (``"out"``/``"in"`` for directed
    links relative to the focus node, ``"undirected"`` otherwise), ``weight``
    and the full ``link`` dict.  Parallel links (for
    example one co-occurrence link per case) produce separate entries.  Results
    are ordered by relation, neighbor label and id, then truncated to ``limit``
    (``limit <= 0`` returns an empty list).  Unknown or malformed queries return
    an empty list.
    """
    max_items = _coerce_nonneg(limit, 50)
    if max_items <= 0:
        return []
    graph = _build_graph(entities, cases)
    nodes = graph["nodes"]
    focus = _resolve_node(nodes, node_query)
    if focus is None:
        return []
    focus_id = focus["id"]
    nodes_by_id = {node["id"]: node for node in nodes}

    items: list[dict[str, Any]] = []
    for link in graph["links"]:
        source_id = link["source"]
        target_id = link["target"]
        if focus_id not in (source_id, target_id) or source_id == target_id:
            continue
        other_id = target_id if source_id == focus_id else source_id
        other = nodes_by_id.get(other_id)
        if other is None:
            continue
        is_case = other["kind"] == "case"
        if link.get("directed"):
            direction = "out" if source_id == focus_id else "in"
        else:
            direction = "undirected"
        items.append({
            "id": other["id"],
            "label": other["label"],
            "kind": other["kind"],
            "etype": "case" if is_case else other.get("etype", ""),
            "value": other.get("case_name", "") if is_case else other.get("value", ""),
            "relation": link["type"],
            "direction": direction,
            "weight": int(link.get("weight", 1)),
            "link": dict(link),
        })
    items.sort(
        key=lambda item: (
            item["relation"],
            item["label"].casefold(),
            item["id"],
            item["direction"],
        )
    )
    return items[:max_items]


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------
def _parse_timestamp(raw: str) -> datetime | None:
    text = raw.strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def timeline(entities: Any, limit: Any = 100) -> list[str]:
    """Return chronological plain-text entity lines.

    Each line is ``<ts> | <etype> | <value> | src: <src> | case: <case>``.
    Valid ISO-8601 timestamps are ordered ascending (timezone-aware, UTC).
    After them come rows with an unparseable timestamp (``(invalid timestamp:
    <raw>)``, sorted by raw text) and finally rows with no timestamp
    (``(no timestamp)``).  Ties are broken deterministically by the remaining
    fields.  Identical visible rows are emitted once.  ``limit`` is the maximum
    number of lines (``<= 0`` returns ``[]``); every line is at most
    :data:`MAX_LINE` characters.
    """
    max_items = _coerce_nonneg(limit, 100)
    if max_items <= 0:
        return []
    rows = _normalized_rows(entities)
    unique: dict[tuple[str, str, str, str, str], dict[str, str]] = {}
    for row in rows:
        key = (
            row["case_name"],
            row["etype"],
            row["value"],
            row["src"],
            row["ts"],
        )
        unique.setdefault(key, row)

    valid: list[tuple[datetime, str, dict[str, str]]] = []
    invalid: list[dict[str, str]] = []
    missing: list[dict[str, str]] = []
    for row in unique.values():
        parsed = _parse_timestamp(row["ts"])
        if parsed is not None:
            valid.append((parsed, row["ts"], row))
        elif row["ts"]:
            invalid.append(row)
        else:
            missing.append(row)
    def tie_key(row: Mapping[str, str]) -> tuple[str, str, str, str]:
        return (
            row["etype"],
            row["value"].casefold(),
            row["src"],
            row["case_name"],
        )

    valid.sort(key=lambda item: (item[0], item[1], *tie_key(item[2])))
    invalid.sort(key=lambda row: (row["ts"].casefold(), row["ts"], *tie_key(row)))
    missing.sort(key=tie_key)

    def format_line(row: Mapping[str, str]) -> str:
        raw_ts = row["ts"]
        if not raw_ts:
            stamp = "(no timestamp)"
        elif _parse_timestamp(raw_ts) is None:
            stamp = f"(invalid timestamp: {raw_ts})"
        else:
            stamp = raw_ts
        case_label = row["case_name"] or "(no case)"
        return _fit(
            f"{stamp} | {row['etype']} | {row['value']} | src: {row['src']} | "
            f"case: {case_label}"
        )

    lines = [format_line(item[2]) for item in valid]
    lines.extend(format_line(row) for row in invalid)
    lines.extend(format_line(row) for row in missing)
    return lines[:max_items]


# ---------------------------------------------------------------------------
# Co-occurrence
# ---------------------------------------------------------------------------
def _pair_entry(
    group_a: Mapping[str, Any],
    group_b: Mapping[str, Any] | None,
    kind: str,
    cases: list[str],
    sources: list[str],
) -> dict[str, Any]:
    return {
        "kind": kind,
        "a": {"etype": group_a["etype"], "value": group_a["value"]},
        "b": None if group_b is None else {
            "etype": group_b["etype"],
            "value": group_b["value"],
        },
        "cases": cases,
        "sources": sources,
        "case_count": len(cases),
        "source_count": len(sources),
        "weight": len(cases) + len(sources),
    }


def co_occurrence(
    entities: Any,
    *,
    min_cases: Any = 2,
    limit: Any = 25,
) -> list[dict[str, Any]]:
    """Find entity values that bridge cases or co-occur in the same case.

    Result entries have ``kind``:

    * ``"cross_case"`` -- one entity value present in at least ``min_cases``
      cases.  ``a`` is the value, ``b`` is None, ``cases`` lists every case it
      appears in, ``sources`` lists its source attributions.
    * ``"shared_cases"`` -- two distinct entity values that appear together in
      at least ``min_cases`` shared cases.  ``cases``/``sources`` list the
      shared cases and co-sourcing labels.
    * ``"co_sourced"`` -- two distinct entity values that appear in the same
      case with the same ``src`` label (but in fewer than ``min_cases`` shared
      cases).

    Every entry has ``a``/``b`` (each ``{"etype", "value"}``; ``b`` is None for
    cross-case entries), ``cases``, ``sources``, ``case_count``,
    ``source_count`` and ``weight`` (``case_count + source_count``).  Results
    are sorted by weight descending then deterministically by kind and values,
    and capped at ``limit`` (``<= 0`` returns ``[]``).

    Candidate pairs are enumerated from per-case and per-(case, source) indexes;
    at most :data:`_PAIR_SCAN_CAP` candidate pairs are scanned, so extremely
    dense cases may omit some pairs.
    """
    max_items = _coerce_nonneg(limit, 25)
    if max_items <= 0:
        return []
    min_count = _coerce_min_cases(min_cases)
    rows = _normalized_rows(entities)
    groups = _group_rows(rows)
    if not groups:
        return []

    ordered_keys = sorted(groups, key=lambda key: (key[0], key[1], groups[key]["value"]))
    case_index: dict[str, list[tuple[str, str]]] = {}
    case_source_index: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for key in ordered_keys:
        group = groups[key]
        for case_name in group["cases"]:
            case_index.setdefault(case_name, []).append(key)
        for case_name, src in group["by_case_src"]:
            case_source_index.setdefault((case_name, src), []).append(key)

    entries: list[dict[str, Any]] = []
    for key in ordered_keys:
        group = groups[key]
        if len(group["cases"]) < min_count:
            continue
        entries.append(
            _pair_entry(
                group,
                None,
                "cross_case",
                _sorted_names(group["cases"]),
                _sorted_names(group["sources"]),
            )
        )

    shared_cases: dict[tuple[tuple[str, str], tuple[str, str]], set[str]] = {}
    shared_sources: dict[tuple[tuple[str, str], tuple[str, str]], set[str]] = {}
    scanned = 0
    scan_exhausted = False

    def scan(keys: list[tuple[str, str]]) -> list[tuple[tuple[str, str], tuple[str, str]]]:
        nonlocal scanned, scan_exhausted
        pairs: list[tuple[tuple[str, str], tuple[str, str]]] = []
        for left_index in range(len(keys) - 1):
            if scan_exhausted:
                break
            left = keys[left_index]
            for right_index in range(left_index + 1, len(keys)):
                if scanned >= _PAIR_SCAN_CAP:
                    scan_exhausted = True
                    break
                scanned += 1
                pairs.append((left, keys[right_index]))
        return pairs

    for case_name in sorted(case_index):
        for pair in scan(case_index[case_name]):
            shared_cases.setdefault(pair, set()).add(case_name)
        if scan_exhausted:
            break
    if not scan_exhausted:
        for case_name, src in sorted(case_source_index):
            for pair in scan(case_source_index[(case_name, src)]):
                shared_cases.setdefault(pair, set()).add(case_name)
                shared_sources.setdefault(pair, set()).add(src)
            if scan_exhausted:
                break

    kind_rank = {"cross_case": 0, "shared_cases": 1, "co_sourced": 2}
    for pair, cases in shared_cases.items():
        sources = shared_sources.get(pair, set())
        if len(cases) >= min_count:
            kind = "shared_cases"
        elif sources:
            kind = "co_sourced"
        else:
            continue
        entries.append(
            _pair_entry(
                groups[pair[0]],
                groups[pair[1]],
                kind,
                _sorted_names(cases),
                _sorted_names(sources),
            )
        )

    def entry_key(entry: Mapping[str, Any]) -> tuple[Any, ...]:
        left = entry["a"]
        right = entry["b"] or {"etype": "", "value": ""}
        return (
            -int(entry["weight"]),
            kind_rank.get(entry["kind"], 9),
            left["etype"],
            left["value"].casefold(),
            left["value"],
            right["etype"],
            right["value"].casefold(),
            right["value"],
        )

    entries.sort(key=entry_key)
    return entries[:max_items]
