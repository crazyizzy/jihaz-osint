"""Tests for jihaz.config: TOML + environment loading, redaction, model choice."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz import config as config_module
from jihaz.config import (
    DEFAULT_BASE_DIR,
    DEFAULT_MODELS,
    AIConfig,
    Config,
    load_config,
    resolve_model,
)


class LoadConfigTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        # Isolate from the operator's real environment and config file.
        self._env = mock.patch.dict(os.environ, {}, clear=True)
        self._env.start()
        self.addCleanup(self._env.stop)

    def write_toml(self, text: str) -> Path:
        path = self.tmp / "config.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def test_defaults_when_file_missing(self):
        cfg = load_config(self.tmp / "does-not-exist.toml")
        self.assertIsInstance(cfg, Config)
        self.assertEqual(cfg.base_dir, DEFAULT_BASE_DIR)
        self.assertEqual(cfg.db_path, DEFAULT_BASE_DIR / "intel.db")
        self.assertFalse(cfg.tor_enabled)
        self.assertTrue(cfg.tor_strict)
        self.assertTrue(cfg.require_scope_confirmation)
        self.assertEqual(cfg.rate_limit, 0.5)
        self.assertTrue(cfg.ai.enabled)
        self.assertEqual(cfg.ai.grounding_check, True)
        self.assertEqual(cfg.ai.host, "http://127.0.0.1:11434")
        self.assertEqual(DEFAULT_MODELS[0], "huihui_ai/qwen2.5-abliterate:0.5b")
        self.assertEqual(cfg.ai.preferred_models[0], "huihui_ai/qwen2.5-abliterate:0.5b")

    def test_toml_base_dir_makes_db_path_follow(self):
        base = self.tmp / "from_toml"
        path = self.write_toml(
            f'base_dir = "{base}"\n'
            "tor_enabled = true\n"
            "timeout = 4\n"
            "rate_limit = 0\n"
            "max_retries = 5\n"
            "allow_plain_http = true\n"
        )
        cfg = load_config(path)
        self.assertEqual(cfg.base_dir, base)
        self.assertEqual(cfg.db_path, base / "intel.db")
        self.assertTrue(cfg.tor_enabled)
        self.assertEqual(cfg.timeout, 4.0)
        self.assertEqual(cfg.rate_limit, 0.0)
        self.assertEqual(cfg.max_retries, 5)
        self.assertTrue(cfg.allow_plain_http)

    def test_env_base_dir_makes_db_path_follow(self):
        base = self.tmp / "from_env"
        with mock.patch.dict(os.environ, {"JIHAZ_BASE_DIR": str(base)}):
            cfg = load_config(self.tmp / "does-not-exist.toml")
        self.assertEqual(cfg.base_dir, base)
        self.assertEqual(cfg.db_path, base / "intel.db")

    def test_explicit_toml_db_path_wins_over_base_dir(self):
        base = self.tmp / "base"
        custom = self.tmp / "custom" / "intel.db"
        path = self.write_toml(
            f'base_dir = "{base}"\ndb_path = "{custom}"\n'
        )
        cfg = load_config(path)
        self.assertEqual(cfg.base_dir, base)
        self.assertEqual(cfg.db_path, custom)
        # An env base_dir override must still not clobber an explicit db_path.
        other = self.tmp / "other_base"
        with mock.patch.dict(os.environ, {"JIHAZ_BASE_DIR": str(other)}):
            cfg2 = load_config(path)
        self.assertEqual(cfg2.base_dir, other)
        self.assertEqual(cfg2.db_path, custom)

    def test_explicit_config_db_path_not_overridden_by_post_init(self):
        custom = self.tmp / "explicit.db"
        cfg = Config(base_dir=self.tmp / "b", db_path=custom)
        self.assertEqual(cfg.db_path, custom)
        self.assertEqual(cfg.base_dir, self.tmp / "b")

    def test_ai_toml_overrides(self):
        path = self.write_toml(
            "[ai]\n"
            "grounding_check = false\n"
            "enabled = false\n"
            "preferred_models = [\"m1:1b\", \"m2:3b\"]\n"
            "chunk_chars = 1000\n"
            "temperature = 0.5\n"
        )
        cfg = load_config(path)
        self.assertFalse(cfg.ai.grounding_check)
        self.assertFalse(cfg.ai.enabled)
        self.assertEqual(cfg.ai.preferred_models, ["m1:1b", "m2:3b"])
        self.assertEqual(cfg.ai.chunk_chars, 1000)
        self.assertEqual(cfg.ai.temperature, 0.5)

    def test_env_overrides_toml_and_defaults(self):
        path = self.write_toml("timeout = 4\ntor_enabled = false\nrequire_scope_confirmation = true\n")
        env = {
            "JIHAZ_TIMEOUT": "9.5",
            "JIHAZ_RATE_LIMIT": "0",
            "JIHAZ_TOR": "1",
            "JIHAZ_REQUIRE_SCOPE": "0",
            "JIHAZ_TOR_PORT": "9150",
            "JIHAZ_AI_HOST": "http://127.0.0.1:9999",
            "JIHAZ_AI_MODEL": "tiny:0.5b",
        }
        with mock.patch.dict(os.environ, env):
            cfg = load_config(path)
        self.assertEqual(cfg.timeout, 9.5)
        self.assertEqual(cfg.rate_limit, 0.0)
        self.assertTrue(cfg.tor_enabled)
        self.assertFalse(cfg.require_scope_confirmation)
        self.assertEqual(cfg.tor_port, 9150)
        self.assertEqual(cfg.ai.host, "http://127.0.0.1:9999")
        self.assertEqual(cfg.ai.preferred_models[0], "tiny:0.5b")

    def test_env_api_keys(self):
        with mock.patch.dict(os.environ, {"JIHAZ_GITHUB_TOKEN": "gh-secret", "HIBP_API_KEY": "hibp-secret"}):
            cfg = load_config(self.tmp / "missing.toml")
        self.assertEqual(cfg.github_token, "gh-secret")
        self.assertEqual(cfg.hibp_api_key, "hibp-secret")

    def test_invalid_toml_and_values_are_tolerated(self):
        broken = self.write_toml("this is [not valid toml\n")
        cfg = load_config(broken)
        self.assertFalse(cfg.tor_enabled)

        path = self.write_toml(
            'tor_enabled = "maybe"\ntimeout = "not-a-number"\nunknown_field = 1\n'
        )
        cfg2 = load_config(path)
        self.assertFalse(cfg2.tor_enabled)
        self.assertEqual(cfg2.timeout, 15.0)

    def test_invalid_env_values_are_ignored(self):
        with mock.patch.dict(os.environ, {"JIHAZ_TOR": "maybe", "JIHAZ_TIMEOUT": "abc"}):
            cfg = load_config(self.tmp / "missing.toml")
        self.assertFalse(cfg.tor_enabled)
        self.assertEqual(cfg.timeout, 15.0)

    def test_ai_disabled_env_flag_should_disable_ai(self):
        with mock.patch.dict(os.environ, {"JIHAZ_AI_DISABLED": "1"}):
            cfg = load_config(self.tmp / "missing.toml")
        self.assertFalse(cfg.ai.enabled)

    def test_api_keys_table(self):
        path = self.write_toml('[api_keys]\nshodan_api_key = "shodan-secret"\n')
        cfg = load_config(path)
        self.assertEqual(cfg.shodan_api_key, "shodan-secret")


class ConfigHelperTests(unittest.TestCase):
    def test_redacted_dict_hides_tokens(self):
        secrets = {
            "github_token": "ghp_SUPERSECRET123",
            "hibp_api_key": "hibp_supersecret",
            "urlscan_api_key": "urlscan_supersecret",
            "abuseipdb_api_key": "abuse_supersecret",
            "shodan_api_key": "shodan_supersecret",
            "virustotal_api_key": "vt_supersecret",
        }
        cfg = Config(**secrets)
        redacted = cfg.redacted_dict()
        for key, secret in secrets.items():
            self.assertEqual(redacted[key], "***")
            self.assertNotEqual(redacted[key], secret)
        dumped = json.dumps(redacted, default=str)
        for secret in secrets.values():
            self.assertNotIn(secret, dumped)
        self.assertIsInstance(redacted["base_dir"], str)
        self.assertIsInstance(redacted["db_path"], str)
        self.assertIsInstance(redacted["ai"], dict)

    def test_redacted_dict_keeps_absent_tokens_none(self):
        cfg = Config()
        redacted = cfg.redacted_dict()
        self.assertIsNone(redacted["github_token"])
        self.assertIsNone(redacted["hibp_api_key"])
        self.assertNotIn("***", json.dumps(redacted, default=str))

    def test_redacted_dict_does_not_leak_ai_secrets(self):
        cfg = Config()
        cfg.ai.api_key = "ollama-secret"
        redacted = cfg.redacted_dict()
        self.assertEqual(redacted["ai"]["api_key"], "***")
        self.assertNotIn("ollama-secret", json.dumps(redacted, default=str))

    def test_resolve_model(self):
        available = ["qwen2.5:1.5b", "llama3.2:3b", "huihui_ai/qwen2.5-abliterate:0.5b"]
        preferred = ["huihui_ai/qwen2.5-abliterate:0.5b", "llama3.2:3b"]
        # Requested exact match wins over preferred.
        self.assertEqual(resolve_model("llama3.2:3b", available, preferred), "llama3.2:3b")
        # Requested substring match.
        self.assertEqual(resolve_model("qwen2.5", available, preferred), "qwen2.5:1.5b")
        # Preferred exact match.
        self.assertEqual(resolve_model(None, available, preferred), "huihui_ai/qwen2.5-abliterate:0.5b")
        # Preferred substring match when exact is absent.
        self.assertEqual(resolve_model(None, ["llama3.2:3b-instruct-q4"], ["llama3.2:3b"]), "llama3.2:3b-instruct-q4")
        # Fallback to the first available model.
        self.assertEqual(resolve_model(None, ["zzz:1b"], ["aaa:1b"]), "zzz:1b")
        self.assertIsNone(resolve_model("x", [], ["x"]))

    def test_ai_config_defaults(self):
        ai = AIConfig()
        self.assertTrue(ai.grounding_check)
        self.assertTrue(ai.enabled)
        self.assertEqual(ai.preferred_models, list(DEFAULT_MODELS))


if __name__ == "__main__":
    unittest.main()
