"""Fixture tests for jihaz.modules.github (REST API JSON, events, rate limit)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import github as github_module
from jihaz.net import HttpError

OPTIONS = {"event_pages": 1, "top_repos": 5, "rate_limit": True}

PROFILE = {
    "login": "alice",
    "id": 42,
    "name": "Alice Example",
    "html_url": "https://github.com/alice",
    "avatar_url": "https://avatars.githubusercontent.com/u/42",
    "company": "Acme",
    "blog": "https://alice.example.net",
    "location": "Wonderland",
    "email": "alice@example.com",
    "twitter_username": "alice",
    "bio": "Fixture bio",
    "public_repos": 1,
    "public_gists": 0,
    "followers": 3,
    "following": 2,
    "created_at": "2020-01-01T00:00:00Z",
    "updated_at": "2024-01-01T00:00:00Z",
    "hireable": True,
    "site_admin": False,
}

EVENTS = [
    {
        "id": "1",
        "type": "PushEvent",
        "created_at": "2024-01-01T12:00:00Z",
        "repo": {"name": "alice/repo1"},
        "payload": {
            "commits": [
                {"author": {"email": "alice@example.com", "name": "Alice Example"}},
            ]
        },
    },
    {
        "id": "2",
        "type": "WatchEvent",
        "created_at": "2024-01-02T03:00:00Z",
        "repo": {"name": "alice/repo1"},
        "payload": {},
    },
]

RATE_LIMIT = {
    "resources": {"core": {"limit": 60, "remaining": 59, "reset": 1700000000, "used": 1}},
}


def routes():
    base = "https://api.github.com/users/alice"
    return [
        (f"{base}/social_accounts", [
            {"provider": "mastodon", "url": "https://mastodon.social/@alice"},
        ]),
        (f"{base}/orgs", [
            {"login": "acme", "html_url": "https://github.com/acme", "description": "Example org"},
        ]),
        (f"{base}/repos?per_page=100&sort=updated", [
            {"name": "repo1", "full_name": "alice/repo1", "html_url": "https://github.com/alice/repo1",
             "stargazers_count": 10, "forks_count": 2, "language": "Python", "description": "Demo repo",
             "homepage": "https://repo.example.net", "fork": False, "archived": False},
        ]),
        (f"{base}/gists?per_page=100", []),
        (f"{base}/keys", []),
        (f"{base}/gpg_keys", []),
        (f"{base}/events/public?per_page=100&page=1", EVENTS),
        ("api.github.com/rate_limit", RATE_LIMIT),
        (base, PROFILE),
    ]


class GitHubFixtureTests(unittest.TestCase):
    def run_module(self, http, target="alice", options=None, **config_overrides):
        ctx = make_ctx(http, make_config(**config_overrides))
        return github_module.MODULE.run(ctx, target, options if options is not None else dict(OPTIONS))

    def test_profile_events_and_sections(self):
        http = FakeHttp(json_routes=routes())
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.target, "alice")

        findings = finding_tuples(result)
        self.assertIn(("username", "alice", "target validation"), findings)
        self.assertIn(("username", "alice", "GitHub API: /users"), findings)
        self.assertIn(("org", "acme", "GitHub API: /orgs"), findings)
        self.assertIn(("url", "https://github.com/alice/repo1", "GitHub API: /repos"), findings)
        self.assertIn(("url", "https://repo.example.net/", "GitHub repo homepage (alice/repo1)"), findings)
        self.assertIn(("url", "https://mastodon.social/@alice", "GitHub social_accounts"), findings)
        self.assertIn(("email", "alice@example.com", "GitHub PushEvent"), findings)
        self.assertIn(("person", "Alice Example", "GitHub profile"), findings)
        # Profile email is recorded as self-reported when present.
        self.assertTrue(any(f[0] == "email" and f[1] == "alice@example.com" for f in findings))

        self.assertEqual(result.raw["username"], "alice")
        self.assertEqual(result.raw["events"], 2)
        self.assertEqual(result.raw["commit_authors"]["alice@example.com"]["count"], 1)
        self.assertEqual(result.raw["event_types"], {"PushEvent": 1, "WatchEvent": 1})
        self.assertEqual(result.raw["rate_limit"]["remaining"], 59)
        self.assertEqual(result.raw["rate_limit"]["limit"], 60)

        self.assertIn("Login: alice", section_text(result, "PROFILE"))
        self.assertIn("Public events analyzed: 2", section_text(result, "PUBLIC EVENTS"))
        self.assertIn("alice@example.com", section_text(result, "COMMIT AUTHOR IDENTITIES (SELF-REPORTED)"))
        self.assertIn("Core API quota remaining: 59/60", section_text(result, "RATE LIMIT"))
        self.assertIn("Unauthenticated requests", section_text(result, "RATE LIMIT"))
        self.assertIn("Public repositories returned: 1", section_text(result, "TOP REPOSITORIES"))
        self.assertIn("Insufficient events for a heuristic", section_text(result, "CHRONINT: ACTIVITY HEURISTIC (LOW CONFIDENCE)"))

    def test_github_token_is_sent_and_rate_limit_section_notes_auth(self):
        http = FakeHttp(json_routes=routes())
        result = self.run_module(http, github_token="ghp_token")
        self.assertEqual(result.status, "ok")
        call = http.calls_for("api.github.com/users/alice")[0]
        self.assertEqual(call["kwargs"]["headers"]["Authorization"], "Bearer ghp_token")
        self.assertEqual(call["kwargs"]["headers"]["Accept"], "application/vnd.github+json")
        self.assertEqual(call["kwargs"]["headers"]["X-GitHub-Api-Version"], "2022-11-28")
        self.assertIn("Authenticated with config.github_token", section_text(result, "RATE LIMIT"))

    def test_rate_limit_probe_can_be_disabled(self):
        http = FakeHttp(json_routes=routes())
        result = self.run_module(http, options={"event_pages": 1, "top_repos": 5, "rate_limit": False})
        self.assertEqual(result.status, "ok")
        self.assertIn("disabled by option rate_limit=false", section_text(result, "RATE LIMIT"))
        self.assertFalse(any("rate_limit" in url for url in http.urls))

    def test_rate_limit_403_is_reported(self):
        routes_403 = [("api.github.com/users/alice", HttpError("HTTP 403", status=403))]
        http = FakeHttp(
            json_routes=routes_403 + [("api.github.com/rate_limit", RATE_LIMIT)],
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("blocked or rate-limited (HTTP 403)" in error for error in result.errors))
        self.assertIn("Profile unavailable", section_text(result, "PROFILE"))
        self.assertIn("Core API quota remaining: 59/60", section_text(result, "RATE LIMIT"))
        self.assertNotIn(("username", "alice", "GitHub API: /users"), finding_tuples(result))
        # App must not crash and must not proceed to sub-resource endpoints after a profile failure.
        self.assertEqual(len([url for url in http.urls if "/users/alice" in url]), 1)

    def test_profile_404_is_a_failed_result(self):
        http = FakeHttp(json_routes=[("api.github.com/users/alice", HttpError("HTTP 404", status=404))])
        result = self.run_module(http)
        self.assertEqual(result.status, "failed")
        self.assertTrue(any("not found" in error for error in result.errors))
        self.assertIn(("username", "alice", "target validation"), finding_tuples(result))
        self.assertFalse(any(f.etype == "username" and f.source == "GitHub API: /users" for f in result.findings))
        self.assertIn("PIVOT LINKS (NOT QUERIED)", result.sections)

    def test_subresource_rate_limit_is_recorded_but_events_still_parsed(self):
        custom = [(pattern, value) for pattern, value in routes() if pattern != "api.github.com/rate_limit"]
        custom = [
            ("api.github.com/rate_limit", RATE_LIMIT),
            ("api.github.com/users/alice/events/public?per_page=100&page=1", EVENTS),
            ("api.github.com/users/alice/repos?per_page=100&sort=updated", HttpError("HTTP 429", status=429)),
        ] + [item for item in custom if "/repos" not in str(item[0]) and "/events" not in str(item[0])]
        http = FakeHttp(json_routes=custom)
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("repositories: blocked or rate-limited" in error for error in result.errors))
        self.assertIn(("email", "alice@example.com", "GitHub PushEvent"), finding_tuples(result))
        self.assertEqual(result.raw["events"], 2)

    def test_invalid_github_username_fails(self):
        for target in ("-bad", "bad-", "bad_user!", "a" * 40, "bad user"):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target=target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_parse_helpers(self):
        info = github_module.parse_rate_limit(RATE_LIMIT)
        self.assertEqual(info["limit"], 60)
        self.assertEqual(info["remaining"], 59)
        self.assertIn("reset_iso", info)
        self.assertEqual(github_module.parse_rate_limit({"resources": {}}), {})
        repos = [
            {"name": "b", "stargazers_count": 5, "forks_count": 1},
            {"name": "a", "stargazers_count": 5, "forks_count": 1},
            {"name": "c", "stargazers_count": 9, "forks_count": 0},
            "not-a-dict",
        ]
        ranked = github_module.rank_repositories(repos, limit=2)
        self.assertEqual([repo["name"] for repo in ranked], ["c", "a"])
        stats = github_module.extract_push_identities(EVENTS)
        self.assertEqual(stats["commits"], 1)
        self.assertEqual(stats["type_counts"]["PushEvent"], 1)
        self.assertEqual(stats["emails"]["alice@example.com"]["count"], 1)
        self.assertEqual(github_module.extract_push_identities([])["commits"], 0)
        window = github_module.quiet_window(stats["hours"])
        self.assertFalse(window["sufficient"])
        self.assertEqual(window["total"], 2)


if __name__ == "__main__":
    unittest.main()
