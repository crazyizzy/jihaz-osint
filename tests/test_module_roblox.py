"""Fixture tests for jihaz.modules.roblox (public APIs; no real network)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import roblox as roblox_module
from jihaz.net import HttpError

USER_ID = 123
LOOKUP = {
    "data": [
        {
            "id": USER_ID,
            "name": "testuser",
            "displayName": "Test User",
            "hasVerifiedBadge": False,
            "requestedUsername": "testuser",
        }
    ]
}
PROFILE = {
    "id": USER_ID,
    "name": "testuser",
    "displayName": "Test User",
    "description": "Contact me at https://example.net or test@example.com",
    "created": "2015-01-01T00:00:00Z",
    "hasVerifiedBadge": False,
    "isBanned": False,
    "externalAppDisplayName": None,
}
AVATAR = {
    "playerAvatarType": "R15",
    "defaultAvatar": False,
    "scales": {"height": 1.05},
    "bodyColors": {"headColor3": "F5CD30"},
    "assets": [{"name": "Hat"}],
    "currentlyWearing": ["1"],
    "emotes": [],
}
THUMBNAIL = {"data": [{"state": "Completed", "imageUrl": "https://tr.rbxcdn.com/avatar.png"}]}
HEADSHOT = {"data": [{"state": "Completed", "imageUrl": "https://tr.rbxcdn.com/headshot.png"}]}
FRIENDS = {"data": [{"id": 124, "name": "friend1", "displayName": "Friend One", "hasVerifiedBadge": False}]}
COUNTS = {"count": 1}
FOLLOWERS = {"count": 10}
FOLLOWING = {"count": 20}
GROUPS = {
    "data": [
        {
            "group": {"id": 10, "name": "Test Group", "memberCount": 100},
            "role": {"id": 20, "name": "Member", "rank": 1},
            "isPrimaryGroup": False,
        }
    ]
}
GAMES = {
    "data": [
        {
            "id": 555,
            "name": "Test Game",
            "description": "A fixture game",
            "rootPlace": {"id": 777},
            "placeVisits": 1000,
            "created": "2020-01-01T00:00:00Z",
            "updated": "2024-01-01T00:00:00Z",
        }
    ],
    "pagination": {"hasNextPage": False},
}
PRESENCE = {
    "userPresences": [
        {"userId": USER_ID, "userPresenceType": 2, "lastLocation": "Test Game",
         "placeId": 777, "rootPlaceId": 777, "universeId": 555, "gameId": "game-1"}
    ]
}


def routes(*, headshot_error=False, groups_error=None):
    base_friends = "friends.roblox.com/v1/users/123"
    return [
        (f"{base_friends}/friends/count", COUNTS),
        (f"{base_friends}/followers/count", FOLLOWERS),
        (f"{base_friends}/followings/count", FOLLOWING),
        (f"{base_friends}/friends", FRIENDS),
        ("groups.roblox.com/v2/users/123/groups/roles", groups_error or GROUPS),
        ("games.roblox.com/v2/users/123/games", GAMES),
        ("thumbnails.roblox.com/v1/users/avatar-headshot",
         HttpError("HTTP 500", status=500) if headshot_error else HEADSHOT),
        ("thumbnails.roblox.com/v1/users/avatar", THUMBNAIL),
        ("avatar.roblox.com/v1/users/123/avatar", AVATAR),
        ("users.roblox.com/v1/users/123", PROFILE),
    ]


class RobloxFixtureTests(unittest.TestCase):
    def run_module(self, http, target="testuser", options=None):
        ctx = make_ctx(http, make_config())
        return roblox_module.MODULE.run(ctx, target, options)

    def make_http(self, **kwargs):
        return FakeHttp(
            post_routes=[("users.roblox.com/v1/usernames/users", LOOKUP)],
            json_routes=routes(**kwargs),
            json_default=HttpError("HTTP 404", status=404),
        )

    def test_username_lookup_profile_and_default_sources(self):
        http = self.make_http()
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.target, "testuser")

        # Username resolution POSTs the documented payload.
        post_calls = http.calls_for("users.roblox.com/v1/usernames/users")
        self.assertEqual(len(post_calls), 1)
        self.assertEqual(post_calls[0]["payload"], {"usernames": ["testuser"], "excludeBannedUsers": False})
        # Groups/games use the current v2 endpoints.
        self.assertIn("https://groups.roblox.com/v2/users/123/groups/roles", http.urls)
        self.assertTrue(any(url.startswith("https://games.roblox.com/v2/users/123/games?") for url in http.urls))
        self.assertFalse(any("/v1/users/123/groups" in url for url in http.urls))

        findings = finding_tuples(result)
        expected = {
            ("username", "testuser", "Roblox Users API"),
            ("person", "Test User", "Roblox Users API"),
            ("url", "https://www.roblox.com/users/123/profile", "Roblox Users API"),
            ("note", "Roblox user ID 123", "Roblox Users API"),
            ("url", "https://example.net", "Roblox Users API (self-reported description)"),
            ("email", "test@example.com", "Roblox Users API (self-reported description)"),
            ("url", "https://tr.rbxcdn.com/headshot.png", "Roblox Thumbnails API"),
            ("url", "https://tr.rbxcdn.com/avatar.png", "Roblox Thumbnails API"),
            ("username", "friend1", "Roblox Friends API"),
            ("org", "Test Group", "Roblox Groups API"),
            ("url", "https://www.roblox.com/games/777", "Roblox Games API"),
        }
        self.assertFalse(expected - findings, f"missing: {expected - findings}")

        raw = result.raw
        self.assertEqual(raw["target_kind"], "username")
        self.assertEqual(raw["user_id"], USER_ID)
        self.assertEqual(raw["username"], "testuser")
        self.assertEqual(raw["display_name"], "Test User")
        self.assertEqual(raw["resolution_source"], "Roblox Users API")
        self.assertTrue(raw["identity_confirmed"])
        self.assertEqual(raw["images"]["headshot"], "https://tr.rbxcdn.com/headshot.png")
        self.assertEqual(raw["avatar"]["avatar_type"], "R15")
        self.assertEqual(raw["friends"]["count"], 1)
        self.assertEqual(raw["friends"]["followers_count"], 10)
        self.assertEqual(raw["friends"]["following_count"], 20)
        self.assertEqual(raw["groups"]["total"], 1)
        self.assertEqual(raw["games"]["returned"], 1)
        self.assertIsNone(raw["presence"])
        self.assertFalse(raw["options"]["include_presence"])

        identity = section_text(result, "IDENTITY")
        self.assertIn("Roblox user ID: 123", identity)
        self.assertIn("Public profile URL: https://www.roblox.com/users/123/profile", identity)
        self.assertIn("Description (self-reported, untrusted)", section_text(result, "PROFILE"))
        self.assertIn("Avatar type: R15", section_text(result, "AVATAR"))
        social = section_text(result, "SOCIAL / GROUPS")
        self.assertIn("Friends count: 1", social)
        self.assertIn("Followers count: 10", social)
        self.assertIn("Group: Test Group", social)
        creations = section_text(result, "PUBLIC CREATIONS")
        self.assertIn("Game: Test Game", creations)
        self.assertIn("https://www.roblox.com/games/777", creations)
        # Privacy-sensitive presence is opt-in and must not be requested by default.
        self.assertNotIn("PRESENCE", result.sections)
        self.assertFalse(any("presence.roblox.com" in url for url in http.urls))
        self.assertIn("Presence not queried by default", section_text(result, "PIVOTS"))

    def test_one_source_failure_is_partial_and_other_data_survives(self):
        http = self.make_http(headshot_error=True)
        result = self.run_module(http)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("Roblox Thumbnails API" in error for error in result.errors))
        findings = finding_tuples(result)
        self.assertIn(("username", "testuser", "Roblox Users API"), findings)
        self.assertIn(("url", "https://www.roblox.com/users/123/profile", "Roblox Users API"), findings)
        self.assertIn(("url", "https://tr.rbxcdn.com/avatar.png", "Roblox Thumbnails API"), findings)
        self.assertNotIn(("url", "https://tr.rbxcdn.com/headshot.png", "Roblox Thumbnails API"), findings)
        self.assertIsNone(result.raw["images"]["headshot"])
        self.assertEqual(result.raw["images"]["full_body"], "https://tr.rbxcdn.com/avatar.png")
        self.assertIn("Headshot image (420x420 PNG, circular): not retrieved", section_text(result, "AVATAR"))

    def test_privacy_restricted_groups_is_a_note_not_an_error(self):
        http = self.make_http(groups_error=HttpError("HTTP 403", status=403))
        result = self.run_module(http)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertIn("not publicly visible", section_text(result, "SOCIAL / GROUPS"))
        self.assertIsNone(result.raw["groups"])

    def test_unknown_username_fails_without_profile_lookup(self):
        http = FakeHttp(
            post_routes=[("users.roblox.com/v1/usernames/users", {"data": []})],
            json_routes=routes(),
            json_default=HttpError("HTTP 404", status=404),
        )
        result = self.run_module(http)
        self.assertEqual(result.status, "failed")
        self.assertTrue(any("user not found" in error.lower() for error in result.errors))
        self.assertEqual(result.findings, [])
        self.assertFalse(any("users.roblox.com/v1/users/123" in url for url in http.urls))

    def test_numeric_user_id_target_skips_username_lookup(self):
        http = self.make_http()
        result = self.run_module(http, target="123")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["target_kind"], "user_id")
        self.assertEqual(result.raw["user_id"], USER_ID)
        self.assertEqual(result.raw["resolution_source"], "operator-supplied numeric user ID")
        self.assertFalse(any("usernames/users" in url for url in http.urls))
        self.assertIn(("username", "testuser", "Roblox Users API"), finding_tuples(result))

    def test_presence_is_opt_in(self):
        http = FakeHttp(
            post_routes=[
                ("users.roblox.com/v1/usernames/users", LOOKUP),
                ("presence.roblox.com/v1/presence/users", PRESENCE),
            ],
            json_routes=routes(),
            json_default=HttpError("HTTP 404", status=404),
        )
        result = self.run_module(
            http,
            options={
                "include_groups": False,
                "include_games": False,
                "include_friends": False,
                "include_presence": True,
            },
        )
        self.assertEqual(result.status, "ok")
        self.assertTrue(result.raw["options"]["include_presence"])
        self.assertIsNotNone(result.raw["presence"])
        self.assertEqual(result.raw["presence"]["presence_label"], "In game")
        self.assertEqual(result.raw["presence"]["last_location"], "Test Game")
        self.assertIn(("location", "Test Game", "Roblox Presence API"), finding_tuples(result))
        presence_call = http.calls_for("presence.roblox.com")[0]
        self.assertEqual(presence_call["method"], "POST_JSON")
        self.assertEqual(presence_call["payload"], {"userIds": [123]})
        self.assertIn("Presence: In game", section_text(result, "PRESENCE"))

    def test_invalid_targets_fail(self):
        for target in ("", "ab", "bad-name", "https://www.roblox.com/users/1/profile", "0", "9" * 21):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target=target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_pure_parsers(self):
        self.assertEqual(roblox_module.parse_target("@123"), ("username", "123"))
        self.assertEqual(roblox_module.parse_target("123"), ("user_id", "123"))
        self.assertEqual(roblox_module.parse_target(" testuser "), ("username", "testuser"))
        with self.assertRaises(ValueError):
            roblox_module.parse_target("bad name")
        users = roblox_module.parse_username_lookup(LOOKUP)
        self.assertEqual(users[0]["id"], USER_ID)
        self.assertEqual(users[0]["name"], "testuser")
        self.assertEqual(roblox_module.parse_username_lookup({"data": []}), [])
        self.assertIsNone(roblox_module.parse_username_lookup("bad"))
        legacy = roblox_module.parse_legacy_lookup({"Id": 5, "Username": "old"})
        self.assertEqual(legacy["id"], 5)
        self.assertIsNone(roblox_module.parse_legacy_lookup({"success": False}))
        profile = roblox_module.parse_profile(PROFILE, USER_ID)
        self.assertEqual(profile["name"], "testuser")
        self.assertEqual(profile["created"], "2015-01-01T00:00:00Z")
        indicators = roblox_module.extract_description_indicators(PROFILE["description"])
        self.assertEqual(indicators["urls"], ["https://example.net"])
        self.assertEqual(indicators["emails"], ["test@example.com"])
        avatar = roblox_module.summarize_avatar(AVATAR)
        self.assertEqual(avatar["avatar_type"], "R15")
        self.assertEqual(avatar["asset_names"], ["Hat"])
        self.assertIsNone(roblox_module.summarize_avatar({"unexpected": 1}))
        image_url, state = roblox_module.parse_thumbnail(HEADSHOT)
        self.assertEqual(image_url, "https://tr.rbxcdn.com/headshot.png")
        self.assertEqual(state, "Completed")
        self.assertEqual(roblox_module.parse_thumbnail({"data": [{"state": "Pending"}]}), (None, "Pending"))
        self.assertEqual(roblox_module.parse_count({"count": 7}), 7)
        self.assertEqual(roblox_module.parse_friends(FRIENDS, 10)["total"], 1)
        groups = roblox_module.parse_groups(GROUPS, 10)
        self.assertEqual(groups["memberships"][0]["group_name"], "Test Group")
        self.assertEqual(groups["memberships"][0]["role_rank"], 1)
        games = roblox_module.parse_games(GAMES, 10)
        self.assertEqual(games["games"][0]["place_id"], 777)
        self.assertFalse(games["has_next_page"])
        presence = roblox_module.parse_presence(PRESENCE, USER_ID)
        self.assertEqual(presence["presence_label"], "In game")
        self.assertEqual(presence["universe_id"], 555)


if __name__ == "__main__":
    unittest.main()
