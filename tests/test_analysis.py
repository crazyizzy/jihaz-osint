"""Offline tests for the deterministic evidence analyst (jihaz.analysis)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz.analysis import ALLOWED_MODULES, SECTION_NAMES, analyze_evidence
from jihaz.modules.base import Finding, ModuleResult


def ent(etype: str, value: str, source: str = "github", confidence: str = "high") -> dict:
    """A stored-entity row in the DB shape (etype/val/src/confidence/detail/ts)."""
    return {
        "etype": etype,
        "val": value,
        "src": source,
        "confidence": confidence,
        "detail": "",
        "ts": "2026-01-01T00:00:00+00:00",
    }


def steps_by_module(out: dict, module: str) -> list[dict]:
    return [step for step in out["candidate_steps"] if step["module"] == module]


def hypothesis_for(out: dict, kind: str, value: str | None = None) -> dict:
    for item in out["hypotheses"]:
        if item["kind"] == kind and (value is None or item["value"] == value):
            return item
    raise AssertionError(f"no {kind} hypothesis for {value!r}")


class EmptyAndMalformedTests(unittest.TestCase):
    def test_empty_inputs_return_empty_structures(self):
        for entities, results, seeds in (
            ([], [], None),
            (None, None, None),
            ([None, {}], [None, {}], []),
            ("junk", "junk", [None, "", "   "]),
        ):
            with self.subTest(entities=entities, results=results, seeds=seeds):
                out = analyze_evidence(entities, results, seeds=seeds)
                self.assertEqual(tuple(out["sections"]), SECTION_NAMES)
                for name in SECTION_NAMES:
                    self.assertEqual(out["sections"][name], [])
                for key in (
                    "hypotheses", "candidate_steps", "gaps", "emails", "handles",
                    "domains", "seeds", "corroborated",
                ):
                    self.assertEqual(out[key], [], key)
                self.assertEqual(out["entity_counts"], {})
                self.assertEqual(out["source_counts"], {})

    def test_malformed_entries_are_ignored_without_crashing(self):
        out = analyze_evidence(
            [None, {}, "junk", {"etype": "email", "val": "  "}],
            [None, {}, "junk", {"findings": None, "errors": None}],
            seeds=[None, "", "   "],
        )
        self.assertEqual(out["hypotheses"], [])
        self.assertEqual(out["candidate_steps"], [])
        self.assertEqual(out["gaps"], [])

    def test_finding_objects_are_accepted(self):
        finding = Finding(
            etype="email", value="solo@example.com", source="github", confidence="high"
        )
        out = analyze_evidence([finding], [])
        item = hypothesis_for(out, "email")
        self.assertEqual(item["confidence"], "medium")  # single strong source
        self.assertEqual(item["value"], "solo@example.com")
        self.assertEqual(item["entities"][0]["etype"], "email")


class CorroborationAndConfidenceTests(unittest.TestCase):
    def test_two_independent_sources_are_high(self):
        out = analyze_evidence(
            [
                ent("email", "a@example.com", "github", "high"),
                ent("email", "A@Example.com", "gravatar", "medium"),
            ],
            [],
        )
        item = hypothesis_for(out, "email", "a@example.com")
        self.assertEqual(item["confidence"], "high")
        self.assertEqual(len(item["sources"]), 2)
        self.assertEqual(len(item["entities"]), 2)
        self.assertEqual(out["entity_counts"], {"email": 2})
        self.assertTrue(any("a@example.com" in line for line in out["sections"]["CORROBORATION"]))
        self.assertIn("distinct values: 1", "\n".join(out["sections"]["EVIDENCE SUMMARY"]))

    def test_single_strong_source_is_medium_not_high(self):
        out = analyze_evidence([ent("handle", "alice", "GitHub API: /users", "high")], [])
        item = hypothesis_for(out, "handle", "alice")
        self.assertEqual(item["confidence"], "medium")
        self.assertIn("Single strong source", item["reason"])
        corr = "\n".join(out["sections"]["CORROBORATION"])
        self.assertIn("No value corroborated", corr)

    def test_target_validation_echo_is_not_corroboration(self):
        out = analyze_evidence(
            [
                ent("handle", "alice", "github", "high"),
                ent("handle", "alice", "target validation", "high"),
            ],
            [],
        )
        item = hypothesis_for(out, "handle", "alice")
        self.assertEqual(item["confidence"], "medium")
        self.assertIn("Single strong source", item["reason"])
        self.assertNotIn("CORROBORATED", "\n".join(out["sections"]["CORROBORATION"]))
        source_mix = "\n".join(out["sections"]["SOURCE MIX"])
        self.assertIn("target echo", source_mix)

    def test_self_reported_and_unverified_sources_stay_low(self):
        out = analyze_evidence(
            [
                ent("email", "a@example.com", "GitHub profile", "high"),
                ent("email", "a@example.com", "Gravatar profile", "high"),
                ent("handle", "alice", "target validation", "high"),
                ent("phone", "+15551234567", "unknown", "high"),
                ent("handle", "bob", "XposedOrNot", "high"),
                ent("handle", "carol", "maigret:github", "high"),
            ],
            [],
        )
        for kind, value in (
            ("email", "a@example.com"),
            ("handle", "alice"),
            ("infra", "+15551234567"),
            ("handle", "bob"),
            ("handle", "carol"),
        ):
            with self.subTest(kind=kind, value=value):
                item = hypothesis_for(out, kind, value)
                self.assertEqual(item["confidence"], "low")
        email_item = hypothesis_for(out, "email", "a@example.com")
        self.assertIn("self-reported", email_item["reason"])
        handle_alice = hypothesis_for(out, "handle", "alice")
        self.assertIn("No independent source", handle_alice["reason"])
        source_mix = "\n".join(out["sections"]["SOURCE MIX"])
        self.assertIn("self-reported profile data is low-weight", source_mix)
        self.assertIn("breach/aggregator data is unverified", source_mix)

    def test_breach_data_is_medium(self):
        out = analyze_evidence([ent("email", "b@example.com", "HIBP", "high")], [])
        item = hypothesis_for(out, "email", "b@example.com")
        self.assertEqual(item["confidence"], "medium")
        self.assertIn("Breach/aggregator data only", item["reason"])
        self.assertIn("unverified", item["reason"])

    def test_conflicting_names_are_reported(self):
        out = analyze_evidence(
            [
                ent("person", "Jane Doe", "GitHub profile", "medium"),
                ent("person", "Jane Smith", "Gravatar profile", "medium"),
                ent("handle", "jane", "github", "high"),
            ],
            [],
        )
        corr = "\n".join(out["sections"]["CORROBORATION"])
        self.assertIn("CONFLICT (identity ambiguity)", corr)
        self.assertIn("Jane Doe", corr)
        self.assertIn("Jane Smith", corr)
        self.assertIn("CONFLICT (ambiguous link)", corr)
        self.assertIn("No value corroborated", corr)


class HypothesisTests(unittest.TestCase):
    def test_hypothesis_kinds_and_supporting_notes(self):
        out = analyze_evidence(
            [
                ent("person", "Jane Doe", "GitHub profile", "medium"),
                ent("username", "jane.doe", "GitHub API: /users", "high"),
                ent("email", "jane.doe@example.com", "GitHub profile", "medium"),
                ent("domain", "example.com", "RDAP", "high"),
                ent("ip", "93.184.216.34", "DNS-over-HTTPS", "high"),
                ent("wallet", "0x" + "a" * 40, "github", "high"),
                ent("url", "https://example.com/i.png", "DuckDuckGo", "medium"),
            ],
            [],
        )
        kinds = {item["kind"] for item in out["hypotheses"]}
        self.assertTrue({"identity", "handle", "email", "domain", "infra", "url"} <= kinds)
        for item in out["hypotheses"]:
            self.assertTrue(
                set(item) >= {"kind", "value", "confidence", "reason", "sources", "entities"}
            )
            self.assertIn(item["confidence"], {"high", "medium", "low"})
            self.assertIsInstance(item["entities"], list)
            self.assertGreaterEqual(len(item["entities"]), 1)

        email_item = hypothesis_for(out, "email", "jane.doe@example.com")
        self.assertEqual(email_item["confidence"], "low")  # only a self-reported source
        self.assertIn("Local part 'jane.doe' matches an observed handle", email_item["reason"])
        self.assertIn("supporting evidence only, not proof", email_item["reason"])
        handle_item = hypothesis_for(out, "handle", "jane.doe")
        self.assertEqual(handle_item["confidence"], "medium")
        self.assertIn("Matches an observed email local part", handle_item["reason"])
        identity_item = hypothesis_for(out, "identity", "Jane Doe")
        self.assertEqual(identity_item["confidence"], "low")
        self.assertIn("supporting evidence only, not proof", identity_item["reason"])
        self.assertEqual(
            hypothesis_for(out, "domain", "example.com")["confidence"], "medium"
        )
        self.assertEqual(hypothesis_for(out, "infra", "93.184.216.34")["confidence"], "medium")

    def test_local_part_match_never_confirms_an_email(self):
        out = analyze_evidence(
            [
                ent("handle", "jane", "github", "high"),
                ent("email", "jane@example.com", "github", "high"),
            ],
            [],
        )
        item = hypothesis_for(out, "email", "jane@example.com")
        self.assertEqual(item["confidence"], "medium")
        self.assertIn("supporting evidence only, not proof", item["reason"])
        text = "\n".join(line for lines in out["sections"].values() for line in lines)
        self.assertNotIn("confirmed", text.lower())

    def test_extra_keys_summarise_observed_values(self):
        out = analyze_evidence(
            [
                ent("email", "jane@example.com", "github", "high"),
                ent("handle", "jane", "github", "high"),
                ent("domain", "example.com", "RDAP", "high"),
            ],
            [],
            seeds=["example.org"],
        )
        self.assertEqual(out["emails"], ["jane@example.com"])
        self.assertEqual(out["handles"], ["jane"])
        self.assertEqual(out["domains"], ["example.com"])
        self.assertEqual(out["seeds"][0]["kind"], "domain")


class GapTests(unittest.TestCase):
    def test_missing_evidence_and_failed_results_are_reported(self):
        result = ModuleResult(key="github", target="alice", title="GitHub: alice")
        result.error("upstream timeout")
        result.status = "failed"
        out = analyze_evidence(
            [ent("handle", "alice", "github", "high")], [result], seeds=["John Doe"]
        )
        text = "\n".join(out["gaps"]).lower()
        self.assertEqual(out["gaps"], out["sections"]["GAPS & NEXT CHECKS"])
        self.assertIn("no email address observed", text)
        self.assertIn("no person or organisation name observed", text)
        self.assertIn("no domain or ip infrastructure observed", text)
        self.assertIn("no value is corroborated by two or more independent sources", text)
        self.assertIn("seed 'john doe' is not corroborated", text)
        self.assertIn("module 'github' failed on 'alice'", text)
        self.assertIn("1 error(s)", text)
        self.assertNotIn("no platform-check result", text)
        self.assertNotIn("no module results supplied", text)

    def test_coverage_gaps_are_grounded_in_module_results(self):
        out = analyze_evidence(
            [ent("email", "jane@example.com", "github", "high")],
            [ModuleResult(key="domain", target="example.com")],
        )
        text = "\n".join(out["gaps"]).lower()
        self.assertIn("no email-module result is present for 'jane@example.com'", text)
        self.assertNotIn("no domain-module result is present for email domain", text)
        self.assertIn("no handle/username observed", text)
        self.assertIn("no ip address observed", text)

    def test_no_gaps_when_evidence_is_covered_and_corroborated(self):
        entities = [
            ent("email", "alice@example.com", "github", "high"),
            ent("email", "alice@example.com", "gravatar", "high"),
            ent("handle", "alice", "github", "high"),
            ent("handle", "alice", "gravatar", "high"),
            ent("domain", "example.com", "RDAP", "high"),
            ent("domain", "example.com", "crt.sh", "high"),
            ent("person", "Alice Smith", "github", "high"),
            ent("person", "Alice Smith", "gravatar", "high"),
            ent("ip", "93.184.216.34", "github", "high"),
            ent("ip", "93.184.216.34", "gravatar", "high"),
        ]
        results = [
            ModuleResult(key="email", target="alice@example.com"),
            ModuleResult(key="domain", target="example.com"),
            ModuleResult(key="username", target="alice"),
        ]
        out = analyze_evidence(entities, results)
        self.assertEqual(out["gaps"], [])
        self.assertEqual(out["sections"]["GAPS & NEXT CHECKS"], [])
        corr = "\n".join(out["sections"]["CORROBORATION"])
        self.assertIn("alice@example.com", corr)
        self.assertIn("example.com", corr)


class CandidateStepTests(unittest.TestCase):
    def test_steps_are_grounded_deduped_sorted_and_validated(self):
        wallet = "0x" + "a" * 40
        entities = [
            ent("email", "jane@example.com", "github", "high"),
            ent("handle", "jane", "github", "high"),
            ent("domain", "example.com", "RDAP", "high"),
            ent("ip", "93.184.216.34", "DNS-over-HTTPS", "high"),
            ent("phone", "+15551234567", "phonenumbers metadata", "high"),
            ent("wallet", wallet, "target validation", "high"),
            ent("url", "https://example.com/pic.png", "github", "high"),
            ent("url", "https://example.com/page", "github", "high"),
            ent("file", "/definitely/not/here.bin", "local filesystem (read-only)", "high"),
        ]
        results = [
            ModuleResult(key="github", target="jane"),
            ModuleResult(key="domain", target="example.com"),
        ]
        out = analyze_evidence(entities, results, max_candidates=100)
        steps = out["candidate_steps"]
        self.assertTrue(steps)
        priorities = [step["priority"] for step in steps]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        for step in steps:
            self.assertIn(step["module"], ALLOWED_MODULES)
            self.assertTrue(step["target"])
            self.assertTrue(step["reason"])
        keys = [(step["module"], step["target"].lower()) for step in steps]
        self.assertEqual(len(keys), len(set(keys)))
        keys_set = set(keys)

        # No ungrounded targets: every target is an observed value or derived from one.
        allowed = {
            "jane@example.com", "jane", "example.com", "93.184.216.34",
            "+15551234567", wallet, "https://example.com/pic.png",
            "https://example.com/page", "/definitely/not/here.bin",
        }
        for step in steps:
            self.assertIn(step["target"].lower(), allowed, step)

        self.assertNotIn(("github", "jane"), keys_set)  # covered by a result
        self.assertNotIn(("domain", "example.com"), keys_set)
        self.assertIn(("email", "jane@example.com"), keys_set)
        self.assertIn(("telegram", "jane"), keys_set)
        self.assertIn(("roblox", "jane"), keys_set)
        self.assertIn(("webarchive", "example.com"), keys_set)
        self.assertIn(("ip", "93.184.216.34"), keys_set)
        self.assertIn(("phone", "+15551234567"), keys_set)
        self.assertIn(("crypto", wallet), keys_set)
        self.assertIn(("image", "https://example.com/pic.png"), keys_set)
        self.assertTrue(steps_by_module(out, "search"))
        self.assertTrue(steps_by_module(out, "dorks"))
        image_targets = {step["target"] for step in steps_by_module(out, "image")}
        self.assertEqual(image_targets, {"https://example.com/pic.png"})
        self.assertEqual(steps_by_module(out, "filemeta"), [])

        limited = analyze_evidence(entities, results, max_candidates=4)
        self.assertEqual(len(limited["candidate_steps"]), 4)
        self.assertEqual(
            [step["priority"] for step in limited["candidate_steps"]],
            priorities[:4],
        )
        self.assertEqual(
            analyze_evidence(entities, results, max_candidates=0)["candidate_steps"], []
        )
        self.assertLessEqual(len(analyze_evidence(entities, results)["candidate_steps"]), 12)

    def test_result_findings_are_evidence_and_prevent_duplicate_checks(self):
        result = ModuleResult(key="github", target="alice", title="GitHub: alice")
        result.add_finding("username", "alice", "GitHub API: /users", confidence="high")
        result.add_finding(
            "email", "alice@example.com", "GitHub profile", confidence="medium"
        )
        out = analyze_evidence([], [result], max_candidates=100)
        keys = {(step["module"], step["target"].lower()) for step in out["candidate_steps"]}
        self.assertEqual(out["entity_counts"], {"email": 1, "username": 1})
        self.assertNotIn(("github", "alice"), keys)
        self.assertIn(("telegram", "alice"), keys)
        self.assertIn(("email", "alice@example.com"), keys)
        self.assertEqual(hypothesis_for(out, "handle", "alice")["confidence"], "medium")

    def test_missing_result_target_uses_findings_for_coverage(self):
        result = ModuleResult(key="github", target="")
        result.add_finding("username", "bob", "GitHub API: /users", confidence="high")
        out = analyze_evidence([], [result], max_candidates=100)
        keys = {(step["module"], step["target"].lower()) for step in out["candidate_steps"]}
        self.assertNotIn(("github", "bob"), keys)
        self.assertIn(("username", "bob"), keys)

    def test_dict_results_are_supported(self):
        results = [{
            "key": "github",
            "target": "bob",
            "status": "ok",
            "findings": [
                {
                    "etype": "username",
                    "value": "bob",
                    "source": "GitHub API: /users",
                    "confidence": "high",
                }
            ],
            "errors": None,
        }]
        out = analyze_evidence([], results, max_candidates=100)
        keys = {(step["module"], step["target"].lower()) for step in out["candidate_steps"]}
        self.assertIn(("telegram", "bob"), keys)
        self.assertNotIn(("github", "bob"), keys)
        self.assertEqual(hypothesis_for(out, "handle", "bob")["confidence"], "medium")

    def test_seed_url_derives_domain_and_image_steps(self):
        out = analyze_evidence(
            [], [], seeds=["https://Example.COM/path/pic.jpg"], max_candidates=100
        )
        keys = {(step["module"], step["target"].lower()) for step in out["candidate_steps"]}
        self.assertIn(("domain", "example.com"), keys)
        self.assertIn(("image", "https://example.com/path/pic.jpg"), keys)


class NameVariantTests(unittest.TestCase):
    def test_full_name_seed_generates_four_low_priority_variants(self):
        variants = {"john.doe", "johndoe", "john_doe", "j.doe"}
        out = analyze_evidence([], [], seeds=["John Doe"], max_candidates=100)
        username_steps = steps_by_module(out, "username")
        self.assertEqual({step["target"] for step in username_steps}, variants)
        for step in username_steps:
            self.assertLess(step["priority"], 50)
        variant_searches = {
            step["target"]
            for step in steps_by_module(out, "search")
            if step["priority"] < 50
        }
        self.assertEqual(variant_searches, variants)
        self.assertIn(
            ("search", "John Doe"),
            {(step["module"], step["target"]) for step in out["candidate_steps"]},
        )
        self.assertIn(
            ("dorks", "John Doe"),
            {(step["module"], step["target"]) for step in out["candidate_steps"]},
        )

    def test_person_evidence_derives_variants_but_org_does_not(self):
        out = analyze_evidence(
            [
                ent("person", "Jane Doe", "GitHub profile", "medium"),
                ent("org", "Acme Corp", "RDAP", "high"),
            ],
            [],
            max_candidates=100,
        )
        username_targets = {step["target"] for step in steps_by_module(out, "username")}
        self.assertIn("jane.doe", username_targets)
        self.assertIn("j.doe", username_targets)
        self.assertNotIn("acme.corp", username_targets)
        search_targets = {step["target"] for step in steps_by_module(out, "search")}
        self.assertIn("Acme Corp", search_targets)

    def test_non_name_keyword_does_not_generate_variants(self):
        out = analyze_evidence([], [], seeds=["John Doe 1985"], max_candidates=100)
        self.assertEqual(steps_by_module(out, "username"), [])
        self.assertIn(
            ("search", "John Doe 1985"),
            {(step["module"], step["target"]) for step in out["candidate_steps"]},
        )

    def test_single_token_seed_is_treated_as_handle_like(self):
        out = analyze_evidence([], [], seeds=["alice"], max_candidates=100)
        keys = {(step["module"], step["target"]) for step in out["candidate_steps"]}
        self.assertIn(("username", "alice"), keys)
        self.assertIn(("search", "alice"), keys)
        self.assertNotIn(("github", "alice"), keys)


class FileAndImageTests(unittest.TestCase):
    def test_filemeta_and_headers_require_existing_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            eml = Path(tmp) / "message.eml"
            eml.write_text("From: sender@example.com\n", encoding="utf-8")
            missing = Path(tmp) / "missing.eml"
            out = analyze_evidence(
                [
                    ent("file", str(eml), "local filesystem (read-only)", "high"),
                    ent("file", str(missing), "local filesystem (read-only)", "high"),
                ],
                [],
                max_candidates=100,
            )
            filemeta = {step["target"] for step in steps_by_module(out, "filemeta")}
            headers = {step["target"] for step in steps_by_module(out, "headers")}
            self.assertEqual(filemeta, {str(eml)})
            self.assertEqual(headers, {str(eml)})

    def test_image_is_proposed_only_for_image_urls(self):
        out = analyze_evidence(
            [
                ent("url", "https://example.com/pic.webp", "github", "high"),
                ent("url", "https://example.com/article", "github", "high"),
            ],
            [],
            max_candidates=100,
        )
        image_targets = {step["target"] for step in steps_by_module(out, "image")}
        self.assertEqual(image_targets, {"https://example.com/pic.webp"})


class SafetyAndDeterminismTests(unittest.TestCase):
    def test_sections_are_plain_single_line_and_bounded(self):
        entities = [
            ent(
                "person",
                "<b>Jane</b> Doe\n<script>alert(1)</script>",
                "GitHub profile",
                "medium",
            ),
            ent("handle", "a" * 200, "github", "high"),
            ent("email", "jane@example.com", "github", "high"),
            ent("url", "javascript:alert(1)", "github", "high"),
        ]
        out = analyze_evidence(entities, [], seeds=["John Doe"], max_candidates=100)
        self.assertTrue(out["candidate_steps"])
        for name in SECTION_NAMES:
            for line in out["sections"][name]:
                self.assertIsInstance(line, str)
                self.assertLessEqual(len(line), 130, line)
                for bad in ("<", ">", "\n", "\r", "\x1b"):
                    self.assertNotIn(bad, line)
        for item in out["hypotheses"]:
            self.assertNotIn("<", item["value"])
            self.assertNotIn(">", item["value"])
        for step in out["candidate_steps"]:
            self.assertNotIn("<", step["target"])

    def test_analysis_is_deterministic(self):
        entities = [
            ent("person", "Jane Doe", "GitHub profile", "medium"),
            ent("email", "jane@example.com", "github", "high"),
            ent("handle", "jane", "github", "high"),
            ent("domain", "example.com", "RDAP", "high"),
        ]
        results = [ModuleResult(key="github", target="jane")]
        first = analyze_evidence(entities, results, seeds=["John Doe"], max_candidates=20)
        second = analyze_evidence(entities, results, seeds=["John Doe"], max_candidates=20)
        self.assertEqual(first, second)

    def test_no_network_access(self):
        entities = [
            ent("email", "jane@example.com", "github", "high"),
            ent("handle", "jane", "github", "high"),
        ]
        result = ModuleResult(key="github", target="jane")
        with mock.patch("socket.socket", side_effect=AssertionError("network attempted")), \
                mock.patch(
                    "socket.create_connection",
                    side_effect=AssertionError("network attempted"),
                ):
            out = analyze_evidence(entities, [result], seeds=["John Doe"])
        self.assertTrue(out["candidate_steps"])
        self.assertTrue(out["hypotheses"])


if __name__ == "__main__":
    unittest.main()
