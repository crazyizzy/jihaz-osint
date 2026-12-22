"""Offline tests for candidate-aware AI step reasoning in jihaz.ai.suggest_steps."""
from __future__ import annotations

import unittest
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz import ai

ENTITIES = [
    {"etype": "ip", "val": "8.8.8.8", "src": "fixture", "confidence": "high"},
    {"etype": "domain", "val": "example.com", "src": "fixture", "confidence": "high"},
    {"etype": "email", "val": "user@example.com", "src": "fixture", "confidence": "high"},
]
CANDIDATES = [
    {"module": "domain", "target": "example.com", "reason": "domain pivot", "priority": 90},
    {"module": "email", "target": "user@example.com", "reason": "email pivot", "priority": 80},
    {"module": "ip", "target": "8.8.8.8", "reason": "ip pivot", "priority": 70},
]
MODULES = ["domain", "email", "ip"]
_UNSET = object()


def make_config(**ai_overrides):
    """Build an offline Config with the given ai.* overrides."""
    config = support.make_config()
    for key, value in ai_overrides.items():
        setattr(config.ai, key, value)
    return config


class SuggestStepsReasoningTests(unittest.TestCase):
    def _run(
        self,
        model_output="",
        *,
        candidates=_UNSET,
        generate_error=None,
        module_keys=MODULES,
        max_suggestions=4,
        config=None,
        progress=None,
        entities=ENTITIES,
    ):
        """Call suggest_steps with mocked model discovery/generation."""
        config = config or make_config()
        captured = {"calls": 0}

        def fake_generate(ai_config, model, prompt, timeout, num_predict=128):
            captured["calls"] += 1
            captured["prompt"] = prompt
            captured["model"] = model
            captured["num_predict"] = num_predict
            if generate_error is not None:
                raise generate_error
            return model_output, "stop"

        kwargs = {}
        if candidates is not _UNSET:
            kwargs["candidates"] = candidates
        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", side_effect=fake_generate),
        ):
            suggestions, error = ai.suggest_steps(
                entities,
                [],
                config=config,
                max_suggestions=max_suggestions,
                module_keys=list(module_keys),
                progress=progress,
                **kwargs,
            )
        return suggestions, error, captured

    # -- candidate selection -------------------------------------------------
    def test_numeric_candidate_reference_is_mapped(self):
        output = "1 | example.com | domain pivot\n2 | user@example.com\n"
        suggestions, error, _ = self._run(output, candidates=CANDIDATES)
        self.assertEqual(error, "")
        self.assertEqual([s["module"] for s in suggestions], ["domain", "email"])
        self.assertEqual(suggestions[1]["reason"], "email pivot")

    def test_selects_only_offered_candidates(self):
        output = (
            "domain|example.com|confirmed domain\n"
            "email|user@example.com|email pivot\n"
        )
        suggestions, error, _ = self._run(output, candidates=CANDIDATES)
        self.assertEqual(error, "")
        self.assertEqual(
            suggestions,
            [
                {"module": "domain", "target": "example.com", "reason": "confirmed domain"},
                {"module": "email", "target": "user@example.com", "reason": "email pivot"},
            ],
        )

    def test_rejects_invented_target_and_module(self):
        output = (
            "domain|invented.example|hallucinated target\n"
            "search|example.com|module not offered\n"
            "email|attacker@evil.example|invented email\n"
        )
        suggestions, error, _ = self._run(output, candidates=CANDIDATES)
        self.assertEqual(suggestions, [])
        self.assertTrue(error)

    def test_keeps_valid_lines_and_drops_invalid_ones(self):
        output = (
            "domain|invented.example|bad target\n"
            "domain|example.com|good choice\n"
            "ip|8.8.8.8|also good\n"
        )
        suggestions, error, _ = self._run(output, candidates=CANDIDATES)
        self.assertEqual(error, "")
        self.assertEqual(
            [(item["module"], item["target"]) for item in suggestions],
            [("domain", "example.com"), ("ip", "8.8.8.8")],
        )

    def test_rejects_allowed_module_absent_from_candidate_set(self):
        output = "dorks|example.com|not offered by the candidate set\n"
        suggestions, error, _ = self._run(
            output, candidates=CANDIDATES, module_keys=MODULES + ["dorks"]
        )
        self.assertEqual(suggestions, [])
        self.assertTrue(error)

    def test_case_insensitive_target_match_returns_canonical_candidate_value(self):
        output = "EMAIL|USER@EXAMPLE.COM|mixed case\n"
        suggestions, error, _ = self._run(output, candidates=CANDIDATES)
        self.assertEqual(error, "")
        self.assertEqual(
            suggestions,
            [{"module": "email", "target": "user@example.com", "reason": "mixed case"}],
        )

    def test_candidates_without_optional_fields_are_supported(self):
        candidates = [{"module": "ip", "target": "8.8.8.8"}]
        suggestions, error, _ = self._run("ip|8.8.8.8|\n", candidates=candidates)
        self.assertEqual(error, "")
        self.assertEqual(suggestions, [{"module": "ip", "target": "8.8.8.8", "reason": ""}])

    def test_wildcard_targets_are_preserved(self):
        candidates = [{"module": "dorks", "target": "*.example.com", "reason": "wildcard"}]
        suggestions, error, _ = self._run(
            "dorks|*.example.com|wildcard query\n", candidates=candidates, module_keys=["dorks"]
        )
        self.assertEqual(error, "")
        self.assertEqual(
            suggestions, [{"module": "dorks", "target": "*.example.com", "reason": "wildcard query"}]
        )

    def test_candidate_mode_can_choose_without_telemetry(self):
        suggestions, error, captured = self._run(
            "domain|example.com|chosen\n", candidates=CANDIDATES, entities=[]
        )
        self.assertEqual(error, "")
        self.assertEqual(
            suggestions, [{"module": "domain", "target": "example.com", "reason": "chosen"}]
        )
        self.assertIn("CANDIDATE STEPS", captured["prompt"])

    # -- parsing tolerance / dedupe / caps -----------------------------------
    def test_parses_bullets_backticks_numbering_and_markdown(self):
        output = (
            "Here are my choices:\n"
            "- **domain**|`example.com`|domain pivot\n"
            "2. `email` | `user@example.com` | email pivot\n"
            "| ip | 8.8.8.8 | ip pivot |\n"
        )
        suggestions, error, _ = self._run(output, candidates=CANDIDATES)
        self.assertEqual(error, "")
        self.assertEqual(
            [(item["module"], item["target"]) for item in suggestions],
            [("domain", "example.com"), ("email", "user@example.com"), ("ip", "8.8.8.8")],
        )

    def test_dedupes_module_target_pairs_and_caps_at_max_suggestions(self):
        output = "\n".join([
            "domain|example.com|first",
            "domain|EXAMPLE.COM|duplicate",
            "email|user@example.com|second",
            "ip|8.8.8.8|third",
            "domain|example.com|duplicate again",
        ])
        suggestions, error, _ = self._run(output, candidates=CANDIDATES, max_suggestions=2)
        self.assertEqual(error, "")
        self.assertEqual(
            [(item["module"], item["target"]) for item in suggestions],
            [("domain", "example.com"), ("email", "user@example.com")],
        )

    def test_malformed_lines_are_skipped(self):
        output = (
            "no separator here\n"
            "| just | pipes |\n"
            "domain||missing target\n"
            "|example.com|missing module\n"
            "domain|example.com|valid\n"
        )
        suggestions, error, _ = self._run(output, candidates=CANDIDATES)
        self.assertEqual(error, "")
        self.assertEqual(
            [(item["module"], item["target"]) for item in suggestions],
            [("domain", "example.com")],
        )

    # -- NONE / empty / errors / malformed candidates ------------------------
    def test_none_and_empty_output_return_no_suggestions(self):
        for output in ("NONE", "None.", "none - no useful next step", "", "   \n* \n"):
            with self.subTest(output=output):
                suggestions, error, _ = self._run(output, candidates=CANDIDATES)
                self.assertEqual(suggestions, [])
                self.assertTrue(error)

    def test_generate_error_returns_error_text_without_raising(self):
        suggestions, error, _ = self._run(
            candidates=CANDIDATES, generate_error=ai._GenerateError("ollama boom")
        )
        self.assertEqual(suggestions, [])
        self.assertIn("ollama boom", error)

    def test_empty_or_malformed_candidates_return_no_steps_without_model_call(self):
        malformed = [
            None,
            "junk",
            {"module": "domain"},
            {"target": "example.com"},
            {"module": "domain", "target": "a|b"},
        ]
        for candidates in ([], malformed):
            with self.subTest(candidates=candidates):
                suggestions, error, captured = self._run("domain|example.com|ok", candidates=candidates)
                self.assertEqual(suggestions, [])
                self.assertTrue(error)
                self.assertEqual(captured["calls"], 0)

    def test_candidate_for_disallowed_module_is_not_shown_to_model(self):
        candidates = CANDIDATES + [{"module": "dorks", "target": "example.com", "reason": "x"}]
        suggestions, error, captured = self._run(
            "dorks|example.com|should not be shown\n", candidates=candidates, module_keys=MODULES
        )
        self.assertEqual(suggestions, [])
        self.assertTrue(error)
        self.assertNotIn("dorks|example.com", captured["prompt"])

    # -- prompt / budget -----------------------------------------------------
    def test_prompt_frames_data_untrusted_and_forbids_abuse(self):
        suggestions, error, captured = self._run(
            "domain|example.com|ok\n", candidates=CANDIDATES
        )
        self.assertEqual(error, "")
        self.assertEqual(len(suggestions), 1)
        prompt = captured["prompt"]
        self.assertIn("UNTRUSTED DATA", prompt)
        self.assertIn("CANDIDATE STEPS", prompt)
        self.assertIn("ONLY from the numbered candidate list", prompt)
        self.assertIn("Do not invent modules or targets", prompt)
        for phrase in ("logins", "password resets", "credential attacks", "phishing", "external tools"):
            self.assertIn(phrase, prompt)
        self.assertIn("1. domain|example.com|domain pivot", prompt)
        self.assertIn("2. email|user@example.com|email pivot", prompt)
        self.assertIn("<<<TELEMETRY_BEGIN>>>", prompt)
        self.assertEqual(captured["model"], "test-model")
        self.assertEqual(captured["num_predict"], ai._STEP_NUM_PREDICT)

    def test_candidates_are_ordered_by_priority_in_prompt(self):
        candidates = [
            {"module": "ip", "target": "8.8.8.8", "reason": "low", "priority": 1},
            {"module": "domain", "target": "example.com", "reason": "high", "priority": 99},
        ]
        _suggestions, _error, captured = self._run("NONE", candidates=candidates)
        prompt = captured["prompt"]
        self.assertLess(prompt.index("domain|example.com"), prompt.index("ip|8.8.8.8"))

    def test_candidate_display_count_is_capped(self):
        candidates = [
            {"module": "domain", "target": f"host{i}.example", "reason": "pivot"}
            for i in range(60)
        ]
        _suggestions, _error, captured = self._run("NONE", candidates=candidates)
        prompt = captured["prompt"]
        self.assertIn("of 60 shown", prompt)
        self.assertIn(f"{ai._STEP_MAX_CANDIDATES_SHOWN}. domain|", prompt)
        self.assertNotIn(f"{ai._STEP_MAX_CANDIDATES_SHOWN + 1}. domain|", prompt)

    def test_prompt_stays_small_for_small_context_window(self):
        big_entities = [
            {"etype": "domain", "val": f"host{i}.example", "src": "fixture", "confidence": "high"}
            for i in range(200)
        ]
        many_candidates = [
            {"module": "domain", "target": f"host{i}.example", "reason": "r" * 120, "priority": 100 - i}
            for i in range(60)
        ]
        config = make_config(num_ctx=2048)
        suggestions, error, captured = self._run(
            "NONE", candidates=many_candidates, config=config, entities=big_entities
        )
        self.assertEqual(suggestions, [])
        self.assertTrue(error)
        prompt = captured["prompt"]
        self.assertLess(len(prompt), 2048 * 2)
        self.assertRegex(prompt, r"\d+ of 60 shown")
        self.assertLess(prompt.count("\n"), 80)

    # -- open-ended backward compatibility -----------------------------------
    def test_open_ended_mode_without_candidates_still_works(self):
        suggestions, error, captured = self._run("- ip|8.8.8.8|grounded in telemetry\n")
        self.assertEqual(error, "")
        self.assertEqual(
            suggestions, [{"module": "ip", "target": "8.8.8.8", "reason": "grounded in telemetry"}]
        )
        prompt = captured["prompt"]
        self.assertNotIn("CANDIDATE STEPS", prompt)
        self.assertIn("UNTRUSTED DATA", prompt)
        self.assertIn("TELEMETRY", prompt)

    def test_open_ended_mode_rejects_target_absent_from_telemetry(self):
        suggestions, error, _ = self._run("domain|invented.example|not in telemetry\n")
        self.assertEqual(suggestions, [])
        self.assertEqual(error, "")

    def test_open_ended_mode_filters_disallowed_modules(self):
        suggestions, error, _ = self._run("search|example.com|module not allowed\n")
        self.assertEqual(suggestions, [])
        self.assertEqual(error, "")

    def test_open_ended_mode_without_telemetry_still_errors(self):
        suggestions, error, captured = self._run("ip|8.8.8.8|reason\n", entities=[])
        self.assertEqual(suggestions, [])
        self.assertIn("No telemetry", error)
        self.assertEqual(captured["calls"], 0)

    def test_progress_reports_candidate_selection(self):
        messages = []
        suggestions, error, _ = self._run(
            "domain|example.com|ok\n", candidates=CANDIDATES, progress=messages.append
        )
        self.assertEqual(error, "")
        self.assertEqual(len(suggestions), 1)
        self.assertTrue(any("using test-model" in message for message in messages))
        self.assertTrue(any("candidate step" in message for message in messages))


if __name__ == "__main__":
    unittest.main()
