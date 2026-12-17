"""Offline tests for jihaz.ai: model discovery, failure handling, synthesis, grounding."""
from __future__ import annotations

import json
import unittest
import urllib.error
import urllib.request
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz import ai
from jihaz.ai import AIBrief, available_models, choose_model, synthesize
from jihaz.config import Config
from jihaz.modules.base import ModuleResult

ENTITIES = [
    {
        "etype": "ip",
        "val": "8.8.8.8",
        "src": "fixture source",
        "confidence": "high",
        "detail": "test entity",
        "ts": "2024-01-01T00:00:00Z",
    }
]


class _FakeUrlResponse:
    def __init__(self, data: bytes):
        self.data = data
        self.closed = False

    def read(self) -> bytes:
        return self.data

    def close(self) -> None:
        self.closed = True


def make_config(**ai_overrides) -> Config:
    config = Config(rate_limit=0)
    for key, value in ai_overrides.items():
        setattr(config.ai, key, value)
    return config


class AvailableModelsTests(unittest.TestCase):
    def test_success_parses_names_and_model_fields(self):
        response = _FakeUrlResponse(b'{"models":[{"name":"m1:1b"},{"model":"m2:3b"},{"name":" "},"junk",{"name":""}]}')
        with mock.patch("jihaz.ai.urllib.request.urlopen", return_value=response) as urlopen:
            models = available_models(make_config())
        self.assertEqual(models, ["m1:1b", "m2:3b"])
        self.assertTrue(response.closed)
        self.assertEqual(urlopen.call_count, 1)
        request = urlopen.call_args.args[0]
        self.assertIsInstance(request, urllib.request.Request)
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/tags")
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 5.0)

    def test_empty_models_list_returns_empty(self):
        with mock.patch(
            "jihaz.ai.urllib.request.urlopen", return_value=_FakeUrlResponse(b'{"models":[]}')
        ):
            self.assertEqual(available_models(make_config()), [])
        with mock.patch("jihaz.ai.urllib.request.urlopen", return_value=_FakeUrlResponse(b"{}")):
            self.assertEqual(available_models(make_config()), [])

    def test_http_error_raises_runtime_error(self):
        error = urllib.error.HTTPError("http://127.0.0.1:11434/api/tags", 500, "boom", {}, None)
        try:
            with mock.patch("jihaz.ai.urllib.request.urlopen", side_effect=error):
                with self.assertRaises(RuntimeError) as ctx:
                    available_models(make_config())
            self.assertIn("HTTP 500", str(ctx.exception))
        finally:
            error.close()

    def test_unreachable_host_raises_runtime_error(self):
        error = urllib.error.URLError(ConnectionRefusedError("refused"))
        with mock.patch("jihaz.ai.urllib.request.urlopen", side_effect=error):
            with self.assertRaises(RuntimeError) as ctx:
                available_models(make_config())
        self.assertIn("unreachable", str(ctx.exception))
        self.assertIn("Ollama", str(ctx.exception))

    def test_invalid_json_and_wrong_payload_raise_runtime_error(self):
        with mock.patch(
            "jihaz.ai.urllib.request.urlopen", return_value=_FakeUrlResponse(b"not json")
        ):
            with self.assertRaises(RuntimeError) as ctx:
                available_models(make_config())
        self.assertIn("invalid JSON", str(ctx.exception))
        with mock.patch(
            "jihaz.ai.urllib.request.urlopen", return_value=_FakeUrlResponse(b"[]")
        ):
            with self.assertRaises(RuntimeError):
                available_models(make_config())
        with mock.patch(
            "jihaz.ai.urllib.request.urlopen", return_value=_FakeUrlResponse(b'{"models": "nope"}')
        ):
            with self.assertRaises(RuntimeError):
                available_models(make_config())

    def test_custom_host_is_used(self):
        with mock.patch(
            "jihaz.ai.urllib.request.urlopen", return_value=_FakeUrlResponse(b'{"models":[]}')
        ) as urlopen:
            available_models(make_config(host="http://127.0.0.1:9999/"))
        self.assertEqual(urlopen.call_args.args[0].full_url, "http://127.0.0.1:9999/api/tags")


class ChooseModelTests(unittest.TestCase):
    def test_choose_model_prefers_requested_then_preferred_then_first(self):
        config = make_config()
        self.assertEqual(
            choose_model(config, ["llama3.2:3b", "qwen2.5:1.5b"]),
            "qwen2.5:1.5b",
        )
        self.assertEqual(choose_model(config, ["llama3.2:3b", "qwen2.5:1.5b"], "llama3.2"), "llama3.2:3b")
        self.assertEqual(choose_model(config, ["llama3.2:3b", "qwen2.5:1.5b"], "qwen2.5"), "qwen2.5:1.5b")
        self.assertEqual(choose_model(config, ["unknown:1b"], "missing"), "unknown:1b")
        self.assertIsNone(choose_model(config, [], "x"))
        self.assertIsNone(choose_model(config, None, None))

    def test_choose_model_uses_preferred_order(self):
        preferred = ["huihui_ai/qwen2.5-abliterate:0.5b", "llama3.2:3b"]
        config = make_config(preferred_models=preferred)
        self.assertEqual(
            choose_model(config, ["llama3.2:3b", "huihui_ai/qwen2.5-abliterate:0.5b"]),
            "huihui_ai/qwen2.5-abliterate:0.5b",
        )


class SynthesizeTests(unittest.TestCase):
    def synthesize(self, config, entities=ENTITIES, results=()):
        return synthesize(
            entities,
            list(results),
            config=config,
            requested_model=None,
            extra_documents=None,
            progress=None,
        )

    def test_disabled_returns_error_brief_without_network(self):
        config = make_config(enabled=False)
        with mock.patch("jihaz.ai.urllib.request.urlopen") as urlopen:
            brief = self.synthesize(config)
        self.assertIsInstance(brief, AIBrief)
        self.assertFalse(brief.ok)
        self.assertEqual(brief.text, "")
        self.assertIn("disabled", brief.error.lower())
        urlopen.assert_not_called()

    def test_no_telemetry_returns_error_brief(self):
        with mock.patch("jihaz.ai.urllib.request.urlopen") as urlopen:
            brief = synthesize([], [], config=make_config(), requested_model=None,
                               extra_documents=None, progress=None)
        self.assertFalse(brief.ok)
        self.assertIn("No telemetry", brief.error)
        self.assertEqual(brief.text, "")
        urlopen.assert_not_called()

    def test_unreachable_host_returns_error_brief_and_never_raises(self):
        error = urllib.error.URLError(ConnectionRefusedError("refused"))
        with mock.patch("jihaz.ai.urllib.request.urlopen", side_effect=error):
            brief = self.synthesize(make_config())
        self.assertIsInstance(brief, AIBrief)
        self.assertFalse(brief.ok)
        self.assertEqual(brief.text, "")
        self.assertIn("unreachable", brief.error)
        self.assertEqual(brief.model, "")
        self.assertGreaterEqual(brief.chunks, 1)
        self.assertEqual(brief.used_chars, 0)
        self.assertGreater(brief.dropped_chars, 0)

    def test_no_available_models_returns_error_brief(self):
        with mock.patch("jihaz.ai.available_models", return_value=[]):
            brief = self.synthesize(make_config())
        self.assertFalse(brief.ok)
        self.assertEqual(brief.model, "")
        self.assertIn("No Ollama model", brief.error)
        self.assertEqual(brief.used_chars, 0)
        self.assertGreater(brief.dropped_chars, 0)

    def test_successful_brief_and_grounding_check_flags_unknown_identifiers(self):
        model_text = "The IP 8.8.8.8 is linked to 203.0.113.9 and 198.51.100.7 in the fixture"
        config = make_config(grounding_check=True)
        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", return_value=(model_text, "stop")) as generate,
            mock.patch("jihaz.ai.urllib.request.urlopen") as urlopen,
        ):
            brief = self.synthesize(config)
        urlopen.assert_not_called()
        self.assertTrue(brief.ok)
        self.assertEqual(brief.model, "test-model")
        self.assertIn("8.8.8.8", brief.text)
        self.assertTrue(brief.text.startswith(model_text))
        self.assertEqual(brief.chunks, 1)
        self.assertGreater(brief.used_chars, 0)
        self.assertEqual(brief.dropped_chars, 0)
        self.assertEqual(set(brief.unverified), {"203.0.113.9", "198.51.100.7"})
        self.assertNotIn("8.8.8.8", brief.unverified)
        self.assertTrue(any("Grounding check" in warning for warning in brief.warnings))
        generate.assert_called_once()

    def test_grounding_accepts_telemetry_identifiers_and_can_be_disabled(self):
        model_text = "Only 8.8.8.8 is present in the telemetry."
        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", return_value=(model_text, "stop")),
        ):
            brief = self.synthesize(make_config(grounding_check=True))
        self.assertTrue(brief.ok)
        self.assertEqual(brief.unverified, [])
        self.assertFalse(any("Grounding check" in warning for warning in brief.warnings))

        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", return_value=("Hallucinated 203.0.113.9.", "stop")),
        ):
            brief_disabled = self.synthesize(make_config(grounding_check=False))
        self.assertTrue(brief_disabled.ok)
        self.assertEqual(brief_disabled.unverified, [])
        self.assertFalse(any("Grounding check" in warning for warning in brief_disabled.warnings))

    def test_grounding_flags_identifiers_followed_by_sentence_punctuation(self):
        model_text = "The source is 198.51.100.7."
        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", return_value=(model_text, "stop")),
        ):
            brief = self.synthesize(make_config(grounding_check=True))
        self.assertTrue(brief.ok)
        self.assertIn("198.51.100.7", brief.unverified)

    def test_generate_failure_returns_error_brief(self):
        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", side_effect=ai._GenerateError("boom")),
        ):
            brief = self.synthesize(make_config())
        self.assertFalse(brief.ok)
        self.assertEqual(brief.text, "")
        self.assertEqual(brief.model, "test-model")
        self.assertIn("boom", brief.error)
        self.assertIn("chunks", {key for key in brief.__dataclass_fields__})
        self.assertGreaterEqual(brief.chunks, 1)

    def test_module_results_are_included_in_telemetry(self):
        result = ModuleResult(key="fake", title="Fake", target="x")
        result.add_section("SECTION", ["telemetry line"])
        result.add_finding("ip", "8.8.8.8", "source")
        seen_prompts: list[str] = []

        def fake_generate(ai_config, model, prompt, timeout, num_predict=128):
            seen_prompts.append(prompt)
            return ("8.8.8.8 appears in telemetry.", "stop")

        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", side_effect=fake_generate),
        ):
            brief = self.synthesize(make_config(), results=[result])
        self.assertTrue(brief.ok)
        self.assertIn("module findings", seen_prompts[0])
        self.assertIn("UNTRUSTED", seen_prompts[0].upper())
        self.assertEqual(brief.unverified, [])

    def test_available_models_failure_is_wrapped(self):
        with (
            mock.patch("jihaz.ai.available_models", side_effect=RuntimeError("tags failed")),
        ):
            brief = self.synthesize(make_config())
        self.assertFalse(brief.ok)
        self.assertIn("tags failed", brief.error)
        self.assertEqual(brief.model, "")

    def test_aibrief_defaults(self):
        brief = AIBrief()
        self.assertEqual(brief.text, "")
        self.assertEqual(brief.model, "")
        self.assertFalse(brief.ok)
        self.assertEqual(brief.unverified, [])
        self.assertEqual(brief.warnings, [])
        self.assertIsInstance(brief.chunks, int)

    def test_import_does_not_touch_network(self):
        # Importing the already-loaded module must not perform any HTTP request.
        import importlib

        with mock.patch("jihaz.ai.urllib.request.urlopen") as urlopen:
            reloaded = importlib.import_module("jihaz.ai")
        urlopen.assert_not_called()
        self.assertIs(reloaded, ai)
        self.assertEqual(ai.AIBrief.__name__, "AIBrief")


if __name__ == "__main__":
    unittest.main()


class UnusableBriefFallbackTests(unittest.TestCase):
    def test_unusable_brief_detection(self):
        for text in (
            "",
            "   \n\n",
            "Not observed in collected data.",
            "Not observed in collected data...",
            "not observed in collected data!",
            "None observed in collected data.",
            "### Key Identifiers\n- Not observed in collected data.\n"
            "## Exposure & Risks\n- None observed.\n## Next Pivots\n- N/A.",
            "**Key Identifiers**\n* No useful telemetry\n*\n**Exposure & Risks**\n* No data",
        ):
            with self.subTest(text=text):
                self.assertTrue(ai._is_unusable_brief(text))
        for text in (
            "The IP 8.8.8.8 is exposed.",
            "Key Identifiers\n- 8.8.8.8\n\nExposure & Risks\n- Not observed in collected data.",
            "Next Pivots\n- Run the ip module on 1.1.1.1",
            "placeholder-ish text with a real fact: example.com",
        ):
            with self.subTest(text=text):
                self.assertFalse(ai._is_unusable_brief(text))
        self.assertTrue(ai._is_unusable_brief(None))

    def test_placeholder_output_is_replaced_with_deterministic_brief(self):
        result = ModuleResult(key="fake", title="Fake", target="x", risk="high", errors=["warning"])
        config = make_config(grounding_check=True)
        payloads = ["Not observed in collected data.", "Not observed in collected data..."]
        for placeholder in payloads:
            with self.subTest(placeholder=placeholder):
                with (
                    mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
                    mock.patch("jihaz.ai._generate", return_value=(placeholder, "stop")),
                ):
                    brief = synthesize(
                        ENTITIES, [result], config=config, requested_model=None,
                        extra_documents=None, progress=None,
                    )
                self.assertTrue(brief.ok)
                self.assertEqual(brief.model, "test-model")
                self.assertNotIn(placeholder, brief.text)
                self.assertIn("DETERMINISTIC FALLBACK", brief.text)
                self.assertIn("KEY IDENTIFIERS", brief.text)
                self.assertIn("EXPOSURE & RISKS", brief.text)
                self.assertIn("NEXT PIVOTS", brief.text)
                self.assertIn("- IP: 8.8.8.8 (source: fixture source)", brief.text)
                self.assertIn("MODEL FALLBACK NOTE", brief.text)
                self.assertTrue(any("Model output was unusable" in warning for warning in brief.warnings))
                # Fallback facts come from stored evidence, so grounding finds no unsupported id.
                self.assertEqual(brief.unverified, [])
                self.assertEqual(brief.dropped_chars, 0)

    def test_fallback_grounding_uses_full_corpus_not_size_capped_included_text(self):
        # per_file_chars=0 removes module documents from the text actually sent to the model,
        # but the deterministic fallback still compiles facts from them; grounding must compare
        # the fallback against the full corpus so those facts are not flagged as unverified.
        result = ModuleResult(
            key="fake", title="Fake", target="x", risk="high",
            errors=["source warning about 198.51.100.7"],
        )
        config = make_config(grounding_check=True, per_file_chars=0)
        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", return_value=("Not observed in collected data.", "stop")),
        ):
            brief = synthesize(
                ENTITIES, [result], config=config, requested_model=None,
                extra_documents=None, progress=None,
            )
        self.assertTrue(brief.ok)
        self.assertIn("198.51.100.7", brief.text)
        self.assertIn("MODEL FALLBACK NOTE", brief.text)
        self.assertTrue(any("Model output was unusable" in warning for warning in brief.warnings))
        self.assertGreater(brief.dropped_chars, 0)
        self.assertEqual(brief.unverified, [])

    def test_substantive_model_output_is_not_replaced(self):
        with (
            mock.patch("jihaz.ai.available_models", return_value=["test-model"]),
            mock.patch("jihaz.ai._generate", return_value=("8.8.8.8 resolves to a fixture host.", "stop")),
        ):
            brief = synthesize(
                ENTITIES, [], config=make_config(), requested_model=None,
                extra_documents=None, progress=None,
            )
        self.assertTrue(brief.ok)
        self.assertIn("8.8.8.8 resolves to a fixture host.", brief.text)
        self.assertNotIn("DETERMINISTIC FALLBACK", brief.text)
        self.assertFalse(any("Model output was unusable" in warning for warning in brief.warnings))
