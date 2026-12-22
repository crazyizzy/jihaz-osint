"""Offline tests for the optional DeepSeek API provider."""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import support
from jihaz import ai
from jihaz.config import Config, load_config


class _Resp:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode("utf-8")
        self.closed = False

    def read(self):
        return self._raw

    def close(self):
        self.closed = True


class DeepSeekConfigTests(unittest.TestCase):
    def test_env_key_syncs_to_ai_and_redacts(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.toml"
            path.write_text("")
            with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-test-secret"}, clear=False):
                cfg = load_config(path)
        self.assertEqual(cfg.deepseek_api_key, "sk-test-secret")
        self.assertEqual(cfg.ai.deepseek_api_key, "sk-test-secret")
        redacted = cfg.redacted_dict()
        self.assertEqual(redacted["deepseek_api_key"], "***")
        self.assertEqual(redacted["ai"]["deepseek_api_key"], "***")
        self.assertNotIn("sk-test-secret", json.dumps(redacted))

    def test_toml_ai_section_key(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.toml"
            path.write_text('[ai]\ndeepseek_api_key = "sk-section"\n')
            cfg = load_config(path)
        self.assertEqual(cfg.ai.deepseek_api_key, "sk-section")
        self.assertEqual(cfg.deepseek_api_key, "sk-section")


class DeepSeekModelTests(unittest.TestCase):
    def _cfg(self, with_key=True):
        cfg = support.make_config()
        cfg.deepseek_api_key = "sk-test" if with_key else None
        cfg.ai.deepseek_api_key = "sk-test" if with_key else None
        return cfg

    def test_available_models_merges_deepseek_with_local(self):
        cfg = self._cfg()
        with mock.patch("urllib.request.urlopen", return_value=_Resp({"models": [{"name": "local:1"}]})):
            names = ai.available_models(cfg)
        self.assertEqual(names, ["local:1", "deepseek-chat", "deepseek-reasoner"])

    def test_available_models_uses_deepseek_when_ollama_down(self):
        cfg = self._cfg()
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            names = ai.available_models(cfg)
        self.assertEqual(names, ["deepseek-chat", "deepseek-reasoner"])
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with self.assertRaises(RuntimeError):
                ai.available_models(self._cfg(with_key=False))

    def test_choose_model_prefers_deepseek_when_key_configured(self):
        names = ["huihui_ai/qwen2.5-abliterate:0.5b", "deepseek-chat", "deepseek-reasoner"]
        self.assertEqual(ai.choose_model(self._cfg(), names), "deepseek-chat")
        self.assertEqual(ai.choose_model(self._cfg(False), names), "huihui_ai/qwen2.5-abliterate:0.5b")
        self.assertEqual(ai.choose_model(self._cfg(), names, "deepseek-reasoner"), "deepseek-reasoner")

    def test_generate_routes_deepseek_payload_and_auth(self):
        cfg = self._cfg()
        captured = {}

        def fake_urlopen(request, timeout=None):
            captured["url"] = request.full_url
            captured["headers"] = {k.lower(): v for k, v in request.header_items()}
            captured["payload"] = json.loads(request.data.decode("utf-8"))
            return _Resp({"choices": [{"message": {"content": "done"}, "finish_reason": "stop"}]})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            text, reason = ai._generate(cfg.ai, "deepseek-chat", "hello", 10, 64)
        self.assertEqual(text, "done")
        self.assertEqual(reason, "stop")
        self.assertTrue(captured["url"].endswith("/chat/completions"))
        self.assertEqual(captured["headers"].get("authorization"), "Bearer sk-test")
        self.assertEqual(captured["payload"]["model"], "deepseek-chat")
        self.assertEqual(captured["payload"]["messages"][0]["content"], "hello")
        self.assertEqual(captured["payload"]["max_tokens"], 64)

    def test_deepseek_generate_requires_key(self):
        cfg = self._cfg(False)
        with self.assertRaises(ai._GenerateError) as ctx:
            ai._generate(cfg.ai, "deepseek-chat", "hello", 10, 64)
        self.assertIn("DeepSeek", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
