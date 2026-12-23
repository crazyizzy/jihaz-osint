"""Offline tests for jihaz.graphlib: pure graph/link-analysis helpers."""
from __future__ import annotations

import json
import unittest
from collections import Counter

import support  # noqa: F401  (sets sys.path)
from jihaz.graphlib import (
    MAX_EDGES,
    MAX_LINE,
    MAX_NODES,
    SECTION_NAMES,
    build_graph,
    co_occurrence,
    graph_stats,
    neighbors,
    shortest_path,
    timeline,
)


def ent(
    etype: str,
    value: str,
    *,
    case: str = "alpha",
    src: str = "github",
    confidence: str = "medium",
    ts: str = "2026-01-01T00:00:00+00:00",
) -> dict:
    """A stored-entity row in the DB shape."""
    return {
        "case_name": case,
        "etype": etype,
        "val": value,
        "src": src,
        "confidence": confidence,
        "ts": ts,
    }


def entity_nodes(graph: dict) -> list[dict]:
    return [node for node in graph["nodes"] if node["kind"] == "entity"]


def case_nodes(graph: dict) -> list[dict]:
    return [node for node in graph["nodes"] if node["kind"] == "case"]


def node_by_value(graph: dict, value: str) -> dict:
    for node in entity_nodes(graph):
        if node["value"].casefold() == value.casefold():
            return node
    raise AssertionError(f"no entity node for {value!r}")


def path_values(path: list[dict] | None) -> list[str]:
    assert path is not None
    return [node.get("value", node.get("case_name", "")) for node in path]


def stats_fixture() -> tuple[list[dict], list[str]]:
    """A connected cross-case cluster, a small case and an isolated entity."""
    entities = [
        ent("email", "bridge@example.com", case="alpha", src="s1"),
        ent("email", "bridge@example.com", case="beta", src="s2"),
        ent("domain", "b.com", case="alpha", src="s1"),
        ent("ip", "1.2.3.4", case="beta", src="s2"),
        ent("other", "orphan", case="", src="s1"),
        ent("phone", "+15550001", case="gamma", src="s3"),
    ]
    return entities, ["alpha", "beta", "gamma"]


class EmptyInputTests(unittest.TestCase):
    def test_empty_graph_is_json_safe_and_zeroed(self):
        graph = build_graph([], None)
        self.assertEqual(graph["nodes"], [])
        self.assertEqual(graph["links"], [])
        self.assertFalse(graph["truncated"])
        self.assertTrue(graph["empty"])
        self.assertEqual(graph["caps"], {"nodes": MAX_NODES, "edges": MAX_EDGES})
        for key in (
            "entities", "entity_rows", "cases", "nodes", "links", "case_nodes",
            "entity_nodes", "truncated_nodes", "truncated_links",
        ):
            self.assertEqual(graph["counts"][key], 0, key)
        self.assertEqual(json.loads(json.dumps(graph)), graph)

    def test_string_entity_input_is_ignored(self):
        self.assertEqual(build_graph("junk")["nodes"], [])
        self.assertEqual(build_graph(None)["links"], [])

    def test_empty_stats(self):
        stats = graph_stats(None, None)
        self.assertEqual(stats["nodes"], 0)
        self.assertEqual(stats["links"], 0)
        self.assertEqual(stats["node_counts"], {"case": 0, "entity": 0})
        self.assertEqual(stats["link_counts"], {})
        self.assertEqual(
            stats["components"],
            {"count": 0, "sizes": [], "largest": 0, "largest_nodes": []},
        )
        self.assertEqual(stats["component_sizes"], [])
        self.assertEqual(stats["largest_component"], 0)
        self.assertEqual(stats["top_degree"], [])
        self.assertEqual(stats["isolated_entities"], [])
        self.assertEqual(stats["entity_types"], {})
        self.assertEqual(stats["cross_case_entities"], [])
        self.assertEqual(stats["case_overlap"], [])
        self.assertEqual(stats["case_overlap_total"], 0)
        self.assertFalse(stats["truncated"])
        self.assertEqual(tuple(stats["sections"]), SECTION_NAMES)
        for name, lines in stats["sections"].items():
            self.assertEqual(lines, [], name)
        self.assertEqual(json.loads(json.dumps(stats)), stats)

    def test_empty_other_helpers(self):
        self.assertIsNone(shortest_path([], "a@example.com", "b.com"))
        self.assertEqual(timeline([], limit=10), [])
        self.assertEqual(co_occurrence([]), [])
        self.assertEqual(neighbors([], "nothing"), [])


class GraphConstructionTests(unittest.TestCase):
    def setUp(self):
        self.entities = [
            ent("email", "Alice@Example.com", case="alpha", src="github", ts="2026-01-02T00:00:00+00:00"),
            ent("email", "alice@example.com", case="alpha", src="hibp", confidence="high",
                ts="2026-01-03T00:00:00+00:00"),
            ent("email", "Alice@Example.com", case="beta", src="search", ts="2026-01-04T00:00:00+00:00"),
            ent("domain", "example.com", case="alpha", src="github"),
        ]
        self.cases = [
            {"name": "alpha", "created_at": "2026-01-01T00:00:00Z"},
            "beta",
            {"name": "gamma"},
        ]
        self.graph = build_graph(self.entities, self.cases)

    def test_case_and_entity_nodes_with_ids(self):
        graph = self.graph
        self.assertEqual(len(case_nodes(graph)), 3)
        self.assertEqual(len(entity_nodes(graph)), 2)
        self.assertEqual(Counter(n["kind"] for n in graph["nodes"]), {"case": 3, "entity": 2})
        ids = [node["id"] for node in graph["nodes"]]
        self.assertEqual(len(ids), len(set(ids)))
        for node in graph["nodes"]:
            self.assertIn(node["kind"], {"case", "entity"})
            self.assertTrue(node["id"])
            self.assertTrue(node["label"])
            self.assertIsInstance(node["degree"], int)

        alpha = next(n for n in case_nodes(graph) if n["case_name"] == "alpha")
        self.assertEqual(alpha["created_at"], "2026-01-01T00:00:00Z")
        self.assertEqual(alpha["entity_count"], 3)
        gamma = next(n for n in case_nodes(graph) if n["case_name"] == "gamma")
        self.assertEqual(gamma["entity_count"], 0)
        self.assertEqual(gamma["created_at"], "")

        email = node_by_value(graph, "alice@example.com")
        self.assertEqual(email["etype"], "email")
        self.assertEqual(email["cases"], ["alpha", "beta"])
        self.assertEqual(email["sources"], ["github", "hibp", "search"])
        self.assertEqual(email["count"], 3)
        self.assertEqual(email["confidence"], "high")
        self.assertEqual(email["ts"], "2026-01-04T00:00:00+00:00")
        domain = node_by_value(graph, "example.com")
        self.assertEqual(domain["cases"], ["alpha"])
        self.assertEqual(domain["count"], 1)

    def test_attribution_and_cooccurrence_links(self):
        graph = self.graph
        attribution = [link for link in graph["links"] if link["type"] == "attribution"]
        cooccurrence = [link for link in graph["links"] if link["type"] == "co_occurrence"]
        self.assertEqual(len(attribution), 3)
        self.assertEqual(len(cooccurrence), 1)
        self.assertEqual(len(graph["links"]), len({(l["source"], l["target"], l["type"], l.get("case"))
                                                    for l in graph["links"]}))

        email_id = node_by_value(graph, "alice@example.com")["id"]
        domain_id = node_by_value(graph, "example.com")["id"]
        case_ids = {node["case_name"]: node["id"] for node in case_nodes(graph)}

        alpha_email = next(
            link for link in attribution
            if link["case"] == "alpha" and link["target"] == email_id
        )
        self.assertEqual(alpha_email["source"], case_ids["alpha"])
        self.assertTrue(alpha_email["directed"])
        self.assertEqual(alpha_email["weight"], 2)
        beta_email = next(
            link for link in attribution if link["case"] == "beta" and link["target"] == email_id
        )
        self.assertEqual(beta_email["weight"], 1)
        self.assertEqual(beta_email["source"], case_ids["beta"])

        link = cooccurrence[0]
        self.assertFalse(link["directed"])
        self.assertEqual(link["case"], "alpha")
        self.assertEqual({link["source"], link["target"]}, {email_id, domain_id})

        degrees = {node["id"]: node["degree"] for node in graph["nodes"]}
        self.assertEqual(degrees[email_id], 3)  # two attributions + one co-occurrence
        self.assertEqual(degrees[domain_id], 2)
        self.assertEqual(degrees[case_ids["alpha"]], 2)  # case nodes only get attributions
        self.assertEqual(degrees[case_ids["beta"]], 1)
        self.assertEqual(degrees[case_ids["gamma"]], 0)

    def test_node_ids_and_links_are_stable_under_reordering(self):
        graph = self.graph
        reversed_graph = build_graph(list(reversed(self.entities)), list(reversed(self.cases)))
        self.assertEqual(graph["nodes"], reversed_graph["nodes"])
        self.assertEqual(graph["links"], reversed_graph["links"])
        self.assertEqual(graph["counts"], reversed_graph["counts"])

    def test_output_is_json_safe(self):
        self.assertEqual(json.loads(json.dumps(self.graph)), self.graph)

    def test_duplicate_casefold_values_merge_but_types_stay_distinct(self):
        entities = [
            ent("email", "User@Example.COM", case="c1"),
            ent("email", "user@example.com", case="c2"),
            ent("EMAIL", "user@example.com", case="c1"),
            ent("domain", "user@example.com", case="c1"),
        ]
        graph = build_graph(entities)
        nodes = entity_nodes(graph)
        self.assertEqual(len(nodes), 2)
        email = next(node for node in nodes if node["etype"] == "email")
        self.assertEqual(email["count"], 3)
        self.assertEqual(email["cases"], ["c1", "c2"])
        domain = next(node for node in nodes if node["etype"] == "domain")
        self.assertEqual(domain["count"], 1)
        self.assertEqual(len(case_nodes(graph)), 2)

    def test_single_mapping_row_and_single_string_case(self):
        graph = build_graph(
            {"etype": "ip", "val": "1.2.3.4", "case_name": "Solo"}, cases="Solo"
        )
        self.assertEqual(len(case_nodes(graph)), 1)
        self.assertEqual(case_nodes(graph)[0]["case_name"], "Solo")
        self.assertEqual(len(entity_nodes(graph)), 1)
        self.assertEqual(len(graph["links"]), 1)
        self.assertEqual(graph["links"][0]["type"], "attribution")
        self.assertEqual(graph["links"][0]["case"], "Solo")

    def test_cases_argument_alone_creates_empty_case_nodes(self):
        graph = build_graph([], cases="Solo")
        self.assertEqual(len(graph["nodes"]), 1)
        self.assertEqual(case_nodes(graph)[0]["case_name"], "Solo")
        self.assertEqual(graph["links"], [])


class StatsTests(unittest.TestCase):
    def setUp(self):
        self.entities, self.cases = stats_fixture()
        self.stats = graph_stats(self.entities, self.cases)

    def test_counts(self):
        stats = self.stats
        self.assertEqual(stats["nodes"], 8)
        self.assertEqual(stats["links"], 7)
        self.assertEqual(stats["node_counts"], {"case": 3, "entity": 5})
        self.assertEqual(stats["link_counts"], {"attribution": 5, "co_occurrence": 2})
        self.assertEqual(stats["counts"]["entities"], 5)
        self.assertEqual(stats["counts"]["entity_rows"], 6)
        self.assertEqual(stats["counts"]["cases"], 3)
        self.assertFalse(stats["truncated"])

    def test_components(self):
        components = self.stats["components"]
        self.assertEqual(components["count"], 3)
        self.assertEqual(components["sizes"], [5, 2, 1])
        self.assertEqual(components["largest"], 5)
        self.assertEqual(self.stats["component_sizes"], [5, 2, 1])
        self.assertEqual(self.stats["largest_component"], 5)
        self.assertEqual(len(components["largest_nodes"]), 5)

    def test_top_degree_and_isolated(self):
        top = self.stats["top_degree"]
        self.assertEqual(top[0]["value"], "bridge@example.com")
        self.assertEqual(top[0]["etype"], "email")
        self.assertEqual(top[0]["degree"], 4)
        self.assertEqual([item["degree"] for item in top], sorted(
            (item["degree"] for item in top), reverse=True
        ))
        self.assertEqual([item["value"] for item in self.stats["isolated_entities"]], ["orphan"])
        self.assertEqual(self.stats["isolated_entities"][0]["etype"], "other")

    def test_entity_types_cross_case_and_overlap(self):
        self.assertEqual(
            self.stats["entity_types"],
            {"domain": 1, "email": 1, "ip": 1, "other": 1, "phone": 1},
        )
        cross = self.stats["cross_case_entities"]
        self.assertEqual(len(cross), 1)
        self.assertEqual(cross[0]["value"], "bridge@example.com")
        self.assertEqual(cross[0]["cases"], ["alpha", "beta"])
        self.assertEqual(cross[0]["case_count"], 2)
        self.assertEqual(self.stats["case_overlap_total"], 1)
        overlap = self.stats["case_overlap"][0]
        self.assertEqual((overlap["case_a"], overlap["case_b"]), ("alpha", "beta"))
        self.assertEqual(overlap["shared_entities"], 1)
        self.assertEqual(overlap["shared"][0]["value"], "bridge@example.com")

    def test_sections_are_plain_text_and_bounded(self):
        sections = self.stats["sections"]
        self.assertEqual(tuple(sections), SECTION_NAMES)
        for name in SECTION_NAMES:
            self.assertTrue(sections[name], name)
            for line in sections[name]:
                self.assertLessEqual(len(line), MAX_LINE, line)
                self.assertNotIn("<", line)
                self.assertNotIn(">", line)
                self.assertNotIn("\n", line)
        self.assertIn("Connected components: 3", sections["COMPONENTS"][0])
        self.assertTrue(
            any("bridge@example.com" in line for line in sections["CROSS-CASE"])
        )
        self.assertTrue(any("bridge@example.com" in line for line in sections["TOP DEGREE"]))

    def test_sections_sanitize_markup(self):
        stats = graph_stats([ent("other", "<script>alert(1)</script>", case="")])
        for lines in stats["sections"].values():
            for line in lines:
                self.assertNotIn("<script", line)
                self.assertLessEqual(len(line), MAX_LINE)
        self.assertEqual(json.loads(json.dumps(stats)), stats)


class PathTests(unittest.TestCase):
    def setUp(self):
        self.entities, self.cases = stats_fixture()

    def test_direct_path_by_value_is_case_insensitive(self):
        path = shortest_path(
            self.entities, "BRIDGE@EXAMPLE.COM", "B.COM", cases=self.cases
        )
        self.assertEqual(path_values(path), ["bridge@example.com", "b.com"])
        for node in path:
            self.assertIsInstance(node, dict)
            self.assertIn("id", node)

    def test_multi_hop_path_across_cases(self):
        path = shortest_path(self.entities, "b.com", "1.2.3.4")
        self.assertEqual(path_values(path), ["b.com", "bridge@example.com", "1.2.3.4"])

    def test_case_node_endpoint_and_mapping_queries(self):
        self.assertEqual(path_values(shortest_path(self.entities, "alpha", "b.com")),
                         ["alpha", "b.com"])
        path = shortest_path(
            self.entities,
            {"etype": "email", "value": "bridge@example.com"},
            {"type": "domain", "val": "b.com"},
        )
        self.assertEqual(path_values(path), ["bridge@example.com", "b.com"])

    def test_exact_node_id_queries(self):
        graph = build_graph(self.entities, self.cases)
        start = node_by_value(graph, "bridge@example.com")["id"]
        end = node_by_value(graph, "1.2.3.4")["id"]
        self.assertEqual(
            path_values(shortest_path(self.entities, start, end)),
            ["bridge@example.com", "1.2.3.4"],
        )

    def test_same_node_returns_single_node_path(self):
        path = shortest_path(self.entities, "bridge@example.com", "bridge@example.com")
        self.assertEqual(len(path), 1)
        self.assertEqual(path_values(path), ["bridge@example.com"])

    def test_no_path_unknown_and_malformed_queries(self):
        self.assertIsNone(shortest_path(self.entities, "bridge@example.com", "orphan"))
        self.assertIsNone(shortest_path(self.entities, "bridge@example.com", "missing"))
        self.assertIsNone(shortest_path(self.entities, "missing", "b.com"))
        self.assertIsNone(shortest_path(self.entities, None, "b.com"))
        self.assertIsNone(shortest_path(self.entities, {}, "b.com"))

    def test_path_is_deterministic_under_reordering(self):
        first = shortest_path(self.entities, "b.com", "1.2.3.4")
        second = shortest_path(list(reversed(self.entities)), "b.com", "1.2.3.4")
        self.assertEqual(path_values(first), path_values(second))


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.entities = [
            ent("email", "b@example.com", ts="2026-01-02T00:00:00Z"),
            ent("email", "a@example.com", case="beta", ts="2025-12-31T23:00:00+00:00"),
            ent("ip", "1.1.1.1", ts="not-a-date"),
            ent("domain", "d.com", ts=""),
            ent("phone", "+15550002", ts="2026-01-01T03:00:00+04:00"),
        ]

    def test_chronological_order_with_bad_timestamps_last(self):
        lines = timeline(self.entities)
        self.assertEqual(len(lines), 5)
        # 2026-01-01T03:00+04:00 equals 2025-12-31T23:00Z; the raw-string tie-break
        # puts the +00:00 row first.
        self.assertIn("2025-12-31T23:00:00+00:00", lines[0])
        self.assertIn("a@example.com", lines[0])
        self.assertIn("2026-01-01T03:00:00+04:00", lines[1])
        self.assertIn("+15550002", lines[1])
        self.assertIn("2026-01-02T00:00:00Z", lines[2])
        self.assertIn("b@example.com", lines[2])
        self.assertIn("(invalid timestamp: not-a-date)", lines[3])
        self.assertIn("1.1.1.1", lines[3])
        self.assertIn("(no timestamp)", lines[4])
        self.assertIn("d.com", lines[4])
        for line in lines:
            self.assertLessEqual(len(line), MAX_LINE)
            self.assertIn(" | ", line)

    def test_line_fields_and_case_labels(self):
        lines = timeline(self.entities)
        line = lines[0]
        self.assertIn("email", line)
        self.assertIn("a@example.com", line)
        self.assertIn("src: github", line)
        self.assertIn("case: beta", line)
        missing = lines[4]
        self.assertIn("src: github", missing)
        self.assertIn("case: alpha", missing)

    def test_limit_and_dedupe(self):
        lines = timeline(self.entities)
        self.assertEqual(timeline(self.entities, limit=2), lines[:2])
        self.assertEqual(timeline(self.entities, limit=0), [])
        self.assertEqual(timeline(self.entities, limit=-5), [])
        self.assertEqual(timeline(self.entities, limit="bogus"), lines)
        duplicated = timeline(self.entities + [dict(self.entities[0])])
        self.assertEqual(duplicated, lines)


class CoOccurrenceTests(unittest.TestCase):
    def setUp(self):
        self.entities = [
            ent("email", "bridge@example.com", case="c1", src="s1"),
            ent("email", "bridge@example.com", case="c2", src="s1"),
            ent("domain", "shared.com", case="c1", src="s1"),
            ent("domain", "shared.com", case="c2", src="s1"),
            ent("email", "peer1@example.com", case="c1", src="s9"),
            ent("email", "peer2@example.com", case="c1", src="s9"),
        ]

    def test_bridge_shared_case_and_co_sourced_entries(self):
        results = co_occurrence(self.entities)
        self.assertEqual(
            Counter(entry["kind"] for entry in results),
            {"cross_case": 2, "shared_cases": 1, "co_sourced": 1},
        )
        for entry in results:
            self.assertIn("a", entry)
            self.assertIn("b", entry)
            self.assertIn("cases", entry)
            self.assertIn("sources", entry)
            self.assertEqual(entry["weight"], entry["case_count"] + entry["source_count"])

        cross = [entry for entry in results if entry["kind"] == "cross_case"]
        self.assertTrue(all(entry["b"] is None for entry in cross))
        self.assertEqual(
            {entry["a"]["value"] for entry in cross},
            {"bridge@example.com", "shared.com"},
        )
        for entry in cross:
            self.assertEqual(entry["cases"], ["c1", "c2"])

        shared = next(entry for entry in results if entry["kind"] == "shared_cases")
        self.assertEqual(
            {shared["a"]["value"], shared["b"]["value"]},
            {"bridge@example.com", "shared.com"},
        )
        self.assertEqual(shared["cases"], ["c1", "c2"])
        self.assertEqual(shared["sources"], ["s1"])
        self.assertEqual(shared["case_count"], 2)
        self.assertEqual(shared["weight"], 3)

        sourced = next(entry for entry in results if entry["kind"] == "co_sourced")
        self.assertEqual(
            {sourced["a"]["value"], sourced["b"]["value"]},
            {"peer1@example.com", "peer2@example.com"},
        )
        self.assertEqual(sourced["cases"], ["c1"])
        self.assertEqual(sourced["sources"], ["s9"])

    def test_min_cases_threshold(self):
        results = co_occurrence(self.entities, min_cases=3)
        # No value spans 3 cases, but same-case/same-source pairs remain co-sourced.
        self.assertEqual([entry["kind"] for entry in results],
                         ["co_sourced", "co_sourced"])
        pairs = {frozenset((entry["a"]["value"], entry["b"]["value"])) for entry in results}
        self.assertEqual(
            pairs,
            {
                frozenset({"bridge@example.com", "shared.com"}),
                frozenset({"peer1@example.com", "peer2@example.com"}),
            },
        )
        self.assertTrue(all(entry["case_count"] < 3 for entry in results))

    def test_limit_and_determinism(self):
        results = co_occurrence(self.entities)
        self.assertEqual(co_occurrence(self.entities, limit=2), results[:2])
        self.assertEqual(co_occurrence(self.entities, limit=0), [])
        self.assertEqual(
            co_occurrence(list(reversed(self.entities))),
            results,
        )


class NeighborsTests(unittest.TestCase):
    def setUp(self):
        self.entities, self.cases = stats_fixture()

    def test_neighbor_relations_and_directions(self):
        result = neighbors(self.entities, "bridge@example.com", cases=self.cases)
        pairs = {(item["etype"], item["value"], item["relation"], item["direction"])
                 for item in result}
        self.assertEqual(
            pairs,
            {
                ("case", "alpha", "attribution", "in"),
                ("case", "beta", "attribution", "in"),
                ("domain", "b.com", "co_occurrence", "undirected"),
                ("ip", "1.2.3.4", "co_occurrence", "undirected"),
            },
        )
        for item in result:
            self.assertIn("link", item)
            self.assertEqual(item["link"]["type"], item["relation"])
            self.assertIn("id", item)

    def test_case_focus_and_limits(self):
        graph = build_graph(self.entities, self.cases)
        case_id = next(n["id"] for n in case_nodes(graph) if n["case_name"] == "alpha")
        result = neighbors(self.entities, case_id)
        self.assertEqual(len(result), 2)  # the two attribution links to alpha's entities
        self.assertTrue(all(item["relation"] == "attribution" for item in result))
        self.assertTrue(all(item["direction"] == "out" for item in result))
        self.assertEqual({item["value"] for item in result},
                         {"bridge@example.com", "b.com"})
        limited = neighbors(self.entities, "bridge@example.com", limit=2)
        self.assertEqual(len(limited), 2)
        self.assertEqual(neighbors(self.entities, "bridge@example.com", limit=0), [])
        self.assertEqual(neighbors(self.entities, "missing-node"), [])
        self.assertEqual(neighbors(self.entities, None), [])


class CapTests(unittest.TestCase):
    def test_node_cap_truncation_metadata(self):
        entities = [ent("email", f"u{i}@example.com", case="alpha") for i in range(10)]
        graph = build_graph(entities, max_nodes=4)
        self.assertEqual(len(graph["nodes"]), 4)
        self.assertEqual(graph["counts"]["case_nodes"], 1)
        self.assertEqual(graph["counts"]["entity_nodes"], 3)
        self.assertEqual(graph["counts"]["entities"], 10)
        self.assertEqual(graph["counts"]["truncated_nodes"], 7)
        self.assertTrue(graph["truncated"])
        self.assertEqual(graph["caps"], {"nodes": 4, "edges": MAX_EDGES})
        values = [node["value"] for node in entity_nodes(graph)]
        self.assertEqual(
            [value.casefold() for value in values],
            ["u0@example.com", "u1@example.com", "u2@example.com"],
        )
        self.assertEqual(json.loads(json.dumps(graph)), graph)

    def test_edge_cap_attribution_first_and_truncation_count(self):
        entities = [ent("email", f"u{i}@example.com", case="alpha") for i in range(10)]
        graph = build_graph(entities, max_edges=2)
        self.assertEqual(len(graph["links"]), 2)
        self.assertTrue(all(link["type"] == "attribution" for link in graph["links"]))
        self.assertEqual(graph["counts"]["truncated_links"], 53)  # 10 + C(10,2) - 2
        self.assertTrue(graph["truncated"])
        self.assertEqual(graph["caps"], {"nodes": MAX_NODES, "edges": 2})
        self.assertFalse(graph["empty"])

    def test_zero_caps(self):
        entities = [ent("email", f"u{i}@example.com", case="alpha") for i in range(10)]
        no_nodes = build_graph(entities, max_nodes=0)
        self.assertEqual(no_nodes["nodes"], [])
        self.assertEqual(no_nodes["links"], [])
        self.assertEqual(no_nodes["counts"]["truncated_nodes"], 11)
        self.assertTrue(no_nodes["truncated"])
        no_edges = build_graph(entities, max_edges=0)
        self.assertEqual(no_edges["links"], [])
        self.assertEqual(no_edges["counts"]["truncated_links"], 55)
        self.assertTrue(no_edges["truncated"])
        self.assertEqual(no_edges["counts"]["nodes"], 11)

    def test_default_caps_are_large(self):
        entities = [ent("email", f"u{i}@example.com", case="alpha") for i in range(30)]
        graph = build_graph(entities)
        self.assertEqual(len(graph["nodes"]), 31)
        self.assertEqual(len(graph["links"]), 30 + 30 * 29 // 2)
        self.assertFalse(graph["truncated"])


class MalformedInputTests(unittest.TestCase):
    def test_malformed_rows_and_cases_are_tolerated(self):
        entities = [
            None,
            "junk",
            7,
            {},
            {"etype": "email"},
            {"val": "   "},
            {
                "etype": "email",
                "val": "ok@example.com",
                "case_name": 123,
                "src": None,
                "confidence": None,
                "ts": 99,
            },
            ["nested"],
        ]
        cases = [None, "", {"name": ""}, "Case X", {"case_name": "Case Y"}, 5]
        graph = build_graph(entities, cases)
        nodes = entity_nodes(graph)
        self.assertEqual(len(nodes), 1)
        node = nodes[0]
        self.assertEqual(node["value"], "ok@example.com")
        self.assertEqual(node["etype"], "email")
        self.assertEqual(node["cases"], ["123"])
        self.assertEqual(node["sources"], ["unknown"])
        self.assertEqual(node["confidence"], "medium")
        self.assertEqual(
            sorted(n["case_name"] for n in case_nodes(graph)),
            ["123", "Case X", "Case Y"],
        )
        self.assertFalse(graph["truncated"])
        self.assertEqual(json.loads(json.dumps(graph)), graph)

    def test_malformed_input_does_not_break_stats_or_timeline(self):
        entities = [
            None,
            "junk",
            {"etype": "email", "val": "ok@example.com", "case_name": 123, "ts": 99},
            {"etype": "ip", "val": "1.2.3.4", "ts": "not-a-date"},
        ]
        stats = graph_stats(entities, [None, "", {"name": ""}])
        self.assertEqual(stats["nodes"], 3)
        for lines in stats["sections"].values():
            for line in lines:
                self.assertLessEqual(len(line), MAX_LINE)
        lines = timeline(entities)
        self.assertTrue(any("(invalid timestamp: not-a-date)" in line for line in lines))
        self.assertTrue(any("(invalid timestamp: 99)" in line for line in lines))

    def test_helpers_tolerate_none_and_unknown_values(self):
        entities = [ent("email", "only@example.com")]
        self.assertEqual(co_occurrence(entities, min_cases="bad"), [])
        self.assertEqual(neighbors(entities, {"id": ""}), [])
        self.assertIsNone(shortest_path(entities, {"etype": "email"}, "only@example.com"))
        self.assertEqual(timeline(entities, limit=None), [timeline(entities)[0]])


if __name__ == "__main__":
    unittest.main()
