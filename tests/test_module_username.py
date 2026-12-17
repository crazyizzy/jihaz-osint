"""Fixture tests for jihaz.modules.username (FakeHttp, no network)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import username as username_module
from jihaz.net import HttpError

OPTIONS = {"use_maigret": False, "workers": 1}

GITHUB_PAYLOAD = {
    "login": "octocat",
    "id": 583231,
    "name": "The Octocat",
    "html_url": "https://github.com/octocat",
    "public_repos": 8,
    "followers": 100,
}


class UsernameFixtureTests(unittest.TestCase):
    def run_module(self, http, target="octocat", options=None):
        ctx = make_ctx(http, make_config())
        return username_module.MODULE.run(ctx, target, options if options is not None else dict(OPTIONS))

    def test_github_api_hit(self):
        http = FakeHttp(json_routes=[("api.github.com/users/octocat", GITHUB_PAYLOAD)])
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        findings = finding_tuples(result)
        self.assertIn(("username", "octocat", "GitHub"), findings)
        self.assertIn(("username", "octocat", "target validation"), findings)
        github_call = http.calls_for("api.github.com/users/octocat")[0]
        self.assertEqual(github_call["kwargs"]["headers"]["Accept"], "application/json")
        self.assertEqual(github_call["kwargs"]["headers"]["X-GitHub-Api-Version"], "2022-11-28")
        self.assertNotIn("Authorization", github_call["kwargs"]["headers"])
        platform = result.raw["platforms"]["GitHub"]
        self.assertEqual(platform["state"], "found")
        self.assertEqual(platform["profile"], "https://github.com/octocat")
        # Other platforms return fixture 404s and classify as not_found without errors.
        self.assertEqual(result.raw["platforms"]["GitLab"]["state"], "not_found")
        self.assertIn("[FOUND] GitHub: https://github.com/octocat", section_text(result, "FOUND"))
        self.assertEqual(result.target, "octocat")

    def test_github_token_is_sent_as_bearer(self):
        http = FakeHttp(json_routes=[("api.github.com/users/octocat", GITHUB_PAYLOAD)])
        ctx = make_ctx(http, make_config(github_token="ghp_test_token"))
        result = username_module.MODULE.run(ctx, "octocat", dict(OPTIONS))
        self.assertEqual(result.raw["platforms"]["GitHub"]["state"], "found")
        headers = http.calls_for("api.github.com/users/octocat")[0]["kwargs"]["headers"]
        self.assertEqual(headers["Authorization"], "Bearer ghp_test_token")

    def test_soft_404_json_object_is_not_a_hit(self):
        # HTTP 200 with a JSON object that has no login: must become UNKNOWN, never FOUND.
        http = FakeHttp(json_routes=[("api.github.com/users/octocat", {"message": "Not Found"})])
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("GitHub" in error and "unreadable" in error for error in result.errors))
        self.assertNotIn(("username", "octocat", "GitHub"), finding_tuples(result))
        self.assertEqual(result.raw["platforms"]["GitHub"]["state"], "unknown")
        self.assertIn("No platform returned a credible hit", section_text(result, "FOUND"))

    def test_github_404_is_not_found_without_error(self):
        http = FakeHttp(
            json_routes=[("api.github.com/users/octocat", HttpError("HTTP 404", status=404))],
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.raw["platforms"]["GitHub"]["state"], "not_found")
        self.assertIn("[NOT FOUND] GitHub", section_text(result, "NOT FOUND"))

    def test_github_rate_limit_is_reported_as_unknown(self):
        http = FakeHttp(
            json_routes=[("api.github.com/users/octocat", HttpError("HTTP 403", status=403))],
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("GitHub: blocked or rate-limited" in error for error in result.errors))
        self.assertEqual(result.raw["platforms"]["GitHub"]["state"], "unknown")
        self.assertNotIn(("username", "octocat", "GitHub"), finding_tuples(result))

    def test_all_sources_failing_is_partial_and_never_raises(self):
        http = FakeHttp(json_default=HttpError("HTTP 500", status=500))
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        self.assertTrue(result.errors)
        self.assertNotIn("found", {platform["state"] for platform in result.raw["platforms"].values()})
        # No source may be reported as a hit.
        self.assertFalse(any(f.source not in {"target validation"} for f in result.findings))

    def test_other_platform_hits_are_classified(self):
        http = FakeHttp(
            json_routes=[
                ("api.github.com/users/octocat", GITHUB_PAYLOAD),
                (
                    "gitlab.com/api/v4/users?username=octocat",
                    [{"username": "octocat", "id": 7, "name": "Octo", "state": "active",
                      "web_url": "https://gitlab.com/octocat"}],
                ),
                ("registry.npmjs.org/-/v1/search?text=maintainer:octocat", {
                    "objects": [{"package": {"name": "octo-pkg", "maintainers": [{"username": "octocat"}]}}],
                }),
            ],
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        states = {name: info["state"] for name, info in result.raw["platforms"].items()}
        self.assertEqual(states["GitHub"], "found")
        self.assertEqual(states["GitLab"], "found")
        self.assertEqual(states["npm"], "found")
        findings = finding_tuples(result)
        self.assertIn(("username", "octocat", "GitLab"), findings)
        self.assertIn(("username", "octocat", "npm"), findings)
        self.assertEqual(result.raw["maigret"], {"ran": False})

    def test_maigret_disabled_and_not_on_path_are_notes(self):
        http = FakeHttp()
        result = self.run_module(http, options={"workers": 1, "use_maigret": False})
        self.assertIn("Disabled by option", section_text(result, "MAIGRET (OPTIONAL ENGINE)"))
        # With use_maigret true but no binary on PATH, the engine is skipped offline.
        from unittest import mock

        with mock.patch("jihaz.modules.username.shutil.which", return_value=None):
            result2 = self.run_module(http, options={"workers": 1, "use_maigret": True})
        self.assertIn("MAIGRET (OPTIONAL ENGINE)", result2.sections)
        self.assertIn("maigret was not found on PATH", section_text(result2, "MAIGRET (OPTIONAL ENGINE)"))

    def test_invalid_target_fails(self):
        result = self.run_module(FakeHttp(), target="bad user!")
        self.assertEqual(result.status, "failed")
        self.assertTrue(result.errors)
        self.assertEqual(result.findings, [])

    def test_parse_github_helpers(self):
        state, detail, url = username_module.parse_github(GITHUB_PAYLOAD, "OCTOCAT")
        self.assertEqual(state, "found")
        self.assertIn("public_repos=8", detail)
        self.assertEqual(url, "https://github.com/octocat")
        state, _detail, url = username_module.parse_github({"login": "someone-else"}, "octocat")
        self.assertEqual(state, "not_found")
        self.assertEqual(url, "")
        with self.assertRaises(ValueError):
            username_module.parse_github({"message": "nope"}, "octocat")
        with self.assertRaises(ValueError):
            username_module.parse_github(["not", "a", "dict"], "octocat")

    def test_parse_hn_null_response_is_not_found(self):
        self.assertEqual(username_module.parse_hn(None, "octocat")[0], "not_found")
        state, _detail, url = username_module.parse_hn(
            {"id": "octocat", "created": 1_700_000_000, "karma": 42}, "octocat"
        )
        self.assertEqual(state, "found")
        self.assertIn("karma=42", _detail)
        self.assertEqual(url, "https://news.ycombinator.com/user?id=octocat")

    def test_parse_gitlab_requires_exact_username(self):
        data = [{"username": "octocat2", "id": 1, "web_url": "https://gitlab.com/octocat2"}]
        self.assertEqual(username_module.parse_gitlab(data, "octocat")[0], "not_found")
        with self.assertRaises(ValueError):
            username_module.parse_gitlab({"message": "x"}, "octocat")


if __name__ == "__main__":
    unittest.main()
