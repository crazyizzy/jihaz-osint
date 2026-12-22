"""Offline tests for the guided Runway planner/engine."""
from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from support import FakeHttp
from jihaz.config import Config
from jihaz.modules.base import ModuleResult, OSINTModule
from jihaz.orchestrator import Orchestrator
from jihaz.runway import (
    RunwayStep,
    classify_seed,
    collect_seed_form,
    initial_steps,
    pivot_steps_for,
    validate_ai_suggestion,
)


class _DomainFake(OSINTModule):
    key = "domain"
    name = "DOMAIN"
    description = "fake domain"
    category = "infrastructure"
    order = 10
    target_label = "DOMAIN"

    def run(self, ctx, target, options=None):
        res = self.result(target)
        res.add_section("DOMAIN SECTION", ["example evidence"])
        res.add_finding("email", "user@example.com", "fake", confidence="high")
        return res


class _EmailFake(OSINTModule):
    key = "email"
    name = "EMAIL"
    description = "fake email"
    category = "identity"
    order = 20
    target_label = "EMAIL"

    def run(self, ctx, target, options=None):
        res = self.result(target)
        res.add_section("EMAIL SECTION", ["email evidence"])
        res.add_finding("note", "email checked", "fake", confidence="high")
        return res


class _DorksFake(OSINTModule):
    key = "dorks"
    name = "DORKS"
    description = "fake dorks"
    category = "specialized"
    order = 50
    target_label = "TARGET"

    def run(self, ctx, target, options=None):
        return self.result(target)


class PlannerTests(unittest.TestCase):
    def test_classify_seed(self):
        self.assertEqual(classify_seed("https://example.com/a"), ("url", "https://example.com/a"))
        self.assertEqual(classify_seed("user@example.com"), ("email", "user@example.com"))
        self.assertEqual(classify_seed("8.8.8.8"), ("ip", "8.8.8.8"))
        self.assertEqual(classify_seed("@Alice"), ("username", "Alice"))
        self.assertEqual(classify_seed("example.com"), ("domain", "example.com"))
        self.assertEqual(classify_seed("+971501234567"), ("phone", "+971501234567"))
        self.assertEqual(classify_seed("0x" + "a" * 40)[0], "wallet")
        self.assertEqual(classify_seed("John Doe"), ("keyword", "John Doe"))
        with tempfile.NamedTemporaryFile() as handle:
            self.assertEqual(classify_seed(handle.name)[0], "file")

    def test_initial_steps_mapping_and_dedupe(self):
        steps = initial_steps(["example.com", "example.com", "@alice", "user@example.com"])
        keys = [(s.module, s.target) for s in steps]
        self.assertIn(("domain", "example.com"), keys)
        self.assertIn(("webarchive", "example.com"), keys)
        self.assertIn(("dorks", "example.com"), keys)
        self.assertIn(("username", "alice"), keys)
        self.assertIn(("github", "alice"), keys)
        self.assertIn(("email", "user@example.com"), keys)
        self.assertEqual(len(keys), len(set(keys)))

    def test_initial_steps_image_url_and_keyword(self):
        steps = initial_steps(["https://example.com/pic.png", "somekeyword"])
        keys = {(s.module, s.target) for s in steps}
        self.assertIn(("image", "https://example.com/pic.png"), keys)
        self.assertIn(("domain", "example.com"), keys)
        self.assertIn(("dorks", "somekeyword"), keys)
        self.assertIn(("username", "somekeyword"), keys)

    def test_pivot_steps_bounded_and_typed(self):
        res = ModuleResult(key="domain", target="example.com")
        res.add_finding("email", "a@example.com", "test", confidence="high")
        res.add_finding("ip", "8.8.8.8", "test", confidence="high")
        res.add_finding("username", "alice", "test", confidence="low")
        pivots = pivot_steps_for(res, 0, max_depth=2)
        keys = {(p.module, p.target) for p in pivots}
        self.assertIn(("email", "a@example.com"), keys)
        self.assertIn(("domain", "example.com"), keys)
        self.assertIn(("ip", "8.8.8.8"), keys)
        self.assertNotIn(("github", "alice"), keys)  # low confidence skipped
        self.assertLessEqual(len(pivots), 6)
        self.assertEqual(pivot_steps_for(res, 2, max_depth=2), [])

    def test_validate_ai_suggestion(self):
        allowed = {"email", "dorks"}
        evidence = "user@example.com example.com"
        self.assertEqual(
            validate_ai_suggestion("email", "user@example.com", allowed_modules=allowed, evidence_text=evidence),
            ("email", "user@example.com"),
        )
        self.assertIsNone(validate_ai_suggestion("nope", "user@example.com", allowed_modules=allowed, evidence_text=evidence))
        self.assertIsNone(validate_ai_suggestion("email", "invented@example.org", allowed_modules=allowed, evidence_text=evidence))
        self.assertIsNone(validate_ai_suggestion("email", "not-an-email", allowed_modules=allowed, evidence_text=evidence))

    def test_collect_seed_form(self):
        answers = ["Jane Doe", "jdoe", "jane@example.com", "", "", "", "", "", "", ""]
        it = iter(answers + [""] * 10)
        seeds = collect_seed_form(lambda _prompt: next(it))
        self.assertIn("Jane Doe", seeds)
        self.assertIn("@jdoe", seeds)
        self.assertIn("jane@example.com", seeds)


class RunwayEngineTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name) / "cases"
        self.config = Config(base_dir=self.base, rate_limit=0, max_retries=0, timeout=1)
        self.orch = Orchestrator(self.config, http=FakeHttp())
        self.modules = {"domain": _DomainFake(), "email": _EmailFake(), "dorks": _DorksFake()}

    def tearDown(self):
        self.orch.close()

    def _run(self, **kwargs):
        with (
            mock.patch("jihaz.modules.discover_modules", return_value=self.modules),
            mock.patch("jihaz.runway.initial_steps", return_value=[RunwayStep("domain", "example.com", "seed")]),
            mock.patch("jihaz.runway.pivot_steps_for", return_value=[]),
        ):
            return self.orch.run_runway(["example.com"], authorized=True, assume_yes=True, interaction="json", **kwargs)

    def test_runway_single_case_persists_and_reports(self):
        outcome = self._run(ai=False)
        self.assertEqual(outcome["case"]["module"], "runway")
        self.assertEqual(len(self.orch.db.list_cases()), 1)
        self.assertEqual(outcome["steps"][0]["module"], "domain")
        self.assertTrue(outcome["entities"])
        self.assertTrue(Path(outcome["dossier_path"]).is_file())
        summary = outcome["results"][0]
        self.assertEqual(summary.key, "runway")
        self.assertIn("STEPS EXECUTED", summary.sections)

    def test_ai_reasoning_requires_approval(self):
        prompts = []
        analysis_payload = {
            "sections": {},
            "hypotheses": [],
            "gaps": [],
            "candidate_steps": [
                {"module": "email", "target": "user@example.com", "reason": "candidate", "priority": 50}
            ],
        }

        def deny(message):
            prompts.append(message)
            return False

        with (
            mock.patch("jihaz.analysis.analyze_evidence", return_value=analysis_payload),
            mock.patch(
                "jihaz.ai.suggest_steps",
                return_value=([{"module": "email", "target": "user@example.com", "reason": "pivot"}], ""),
            ),
        ):
            outcome = self._run(ai=False, ai_reasoning=True, max_ai_rounds=1, approver=deny)
        self.assertEqual(len(outcome["steps"]), 1)
        self.assertEqual(prompts and "AI suggests step: email on user@example.com" in prompts[0], True)
        self.assertEqual(outcome["ai_suggestions"][0]["status"], "declined")

        with (
            mock.patch("jihaz.analysis.analyze_evidence", return_value=analysis_payload),
            mock.patch(
                "jihaz.ai.suggest_steps",
                return_value=([{"module": "email", "target": "user@example.com", "reason": "pivot"}], ""),
            ),
        ):
            outcome = self._run(ai=False, ai_reasoning=True, max_ai_rounds=1, approver=lambda _m: True)
        self.assertEqual([s["module"] for s in outcome["steps"]], ["domain", "email"])
        self.assertEqual(outcome["ai_suggestions"][0]["status"], "approved")

    def test_ai_reasoning_rejects_unapproved_invalid(self):
        analysis_payload = {
            "sections": {},
            "hypotheses": [],
            "gaps": [],
            "candidate_steps": [
                {"module": "email", "target": "user@example.com", "reason": "candidate", "priority": 50}
            ],
        }
        with (
            mock.patch("jihaz.analysis.analyze_evidence", return_value=analysis_payload),
            mock.patch(
                "jihaz.ai.suggest_steps",
                return_value=([{"module": "email", "target": "invented@example.org", "reason": "bad"}], ""),
            ),
        ):
            outcome = self._run(ai=False, ai_reasoning=True, max_ai_rounds=1, approver=lambda _m: True)
        self.assertEqual([s["module"] for s in outcome["steps"]], ["domain"])
        self.assertEqual(outcome["ai_suggestions"][0]["status"], "rejected-invalid")

    def test_ai_reasoning_can_propose_approved_external_engine(self):
        from jihaz import external
        from jihaz.modules.base import Finding

        ext_result = external.ExternalResult(
            tool="holehe",
            target="user@example.com",
            status="ok",
            findings=[Finding("note", "registered on example", "holehe", confidence="medium")],
        )
        analysis_payload = {"sections": {}, "hypotheses": [], "gaps": [], "candidate_steps": []}
        tools_payload = [
            {
                "name": "holehe",
                "label": "Holehe",
                "available": True,
                "interactive": False,
                "target_label": "EMAIL",
                "description": "fake holehe",
            }
        ]
        with (
            mock.patch("jihaz.analysis.analyze_evidence", return_value=analysis_payload),
            mock.patch("jihaz.external.available_tools", return_value=tools_payload),
            mock.patch("jihaz.external.preflight_tool", return_value="/bin/holehe"),
            mock.patch("jihaz.external.run_external_tool", return_value=ext_result),
            mock.patch(
                "jihaz.ai.suggest_steps",
                return_value=([{"module": "holehe", "target": "user@example.com", "reason": "external"}], ""),
            ),
        ):
            outcome = self._run(ai=False, ai_reasoning=True, max_ai_rounds=1, approver=lambda _m: True)
        self.assertEqual([s["module"] for s in outcome["steps"]], ["domain", "holehe"])
        self.assertEqual(outcome["ai_suggestions"][0]["status"], "approved")


if __name__ == "__main__":
    unittest.main()
