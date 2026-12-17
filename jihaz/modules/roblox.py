"""Passive Roblox profile enrichment via official public Web APIs.

Resolves a Roblox username or numeric user ID and gathers public profile,
avatar, friends/followers, group and creation data. Only unauthenticated public
endpoints are used: no cookies, tokens, CSRF handling, account endpoints, or
privacy-setting bypasses. Presence is privacy-sensitive and documented by
Roblox as cookie-auth, so it is disabled by default and must be explicitly
enabled as an anonymous best-effort attempt. Each source is fetched
independently; failures and privacy-restricted responses are reported in the
result instead of aborting the enrichment.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from .base import ModuleContext, ModuleResult, OSINTModule
from ..util import human_int, strip_ansi, truncate, utc_iso, validate_http_url

USERNAME_LOOKUP_URL = "https://users.roblox.com/v1/usernames/users"
LEGACY_LOOKUP_URL = "https://api.roblox.com/users/get-by-username"
USERS_API = "https://users.roblox.com/v1/users"
AVATAR_API = "https://avatar.roblox.com/v1/users"
THUMBNAIL_HEADSHOT_URL = "https://thumbnails.roblox.com/v1/users/avatar-headshot"
THUMBNAIL_AVATAR_URL = "https://thumbnails.roblox.com/v1/users/avatar"
FRIENDS_API = "https://friends.roblox.com/v1/users"
GROUPS_API = "https://groups.roblox.com/v2/users"
GAMES_API = "https://games.roblox.com/v2/users"
PRESENCE_API = "https://presence.roblox.com/v1/presence/users"
PROFILE_URL_TEMPLATE = "https://www.roblox.com/users/{user_id}/profile"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
_PRESENCE_LABELS = {0: "Offline", 1: "Online (website)", 2: "In game", 3: "In Studio"}
_DESC_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_DESC_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_LEGACY_SOURCE = "Roblox Legacy Users API (api.roblox.com fallback)"
_DESCRIPTION_SOURCE = "Roblox Users API (self-reported description)"


# -- text / value helpers ------------------------------------------------------
def _one_line(value: Any, maxlen: int = 200) -> str:
    """Sanitize untrusted API/operator text into a single printable line."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("\t", " ")
    text = strip_ansi(text)
    text = re.sub(r"\s+", " ", text).strip()
    return truncate(text, maxlen)


def _as_int(value: Any) -> int | None:
    """Coerce an API id/count to int; reject bools, junk and absurd digit lengths."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,20}", value.strip()):
        return int(value.strip())
    return None


def _as_count(value: Any) -> int | None:
    """Return a non-negative integer count, or None."""
    number = _as_int(value)
    if number is None or number < 0:
        return None
    return number


def _optional_bool(payload: dict[str, Any], key: str) -> bool | None:
    """Read a boolean API field without inventing a default when it is absent."""
    value = payload.get(key)
    if isinstance(value, bool):
        return value
    if value in (0, 1) and not isinstance(value, bool):
        return bool(value)
    return None


def _status_code(exc: BaseException) -> int | None:
    """HTTP status attached to an HttpError-like exception, if any."""
    status = getattr(exc, "status", None)
    return status if isinstance(status, int) else None


def _is_restricted(exc: BaseException) -> bool:
    """True when an API rejected anonymous access because of privacy or auth."""
    return _status_code(exc) in {401, 403}


def _error_text(exc: BaseException, limit: int = 240) -> str:
    """Sanitized one-line error description for ModuleResult.errors."""
    text = _one_line(str(exc), limit) or type(exc).__name__
    status = _status_code(exc)
    if status and f"HTTP {status}" not in text:
        text = f"HTTP {status}: {text}"
    return truncate(text, limit)


def _option_bool(options: dict[str, Any], key: str, default: bool = True) -> bool:
    """Interpret a module option accepting booleans or common string forms."""
    value = options.get(key, default)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off"}:
            return False
    return default


def _option_int(options: dict[str, Any], key: str, default: int, *, low: int, high: int) -> int:
    """Clamp an integer option into [low, high]."""
    value = options.get(key, default)
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    return max(low, min(high, number))


def _games_page_limit(max_items: int) -> int:
    """Pick the nearest games API page limit (10, 25 or 50) for max_items."""
    if max_items <= 10:
        return 10
    if max_items <= 25:
        return 25
    return 50


# -- target / parser helpers ---------------------------------------------------
def parse_target(value: Any) -> tuple[str, str]:
    """Validate a Roblox target; return ("user_id", "123") or ("username", "Name").

    Usernames are 3-20 letters/digits/underscores; a leading ``@`` forces
    username interpretation (useful for all-digit usernames). A bare digit
    string is interpreted as a numeric user ID.
    """
    text = strip_ansi("" if value is None else str(value)).strip()
    if not text:
        raise ValueError("a Roblox username or numeric user ID is required")
    if "://" in text or "/" in text:
        raise ValueError("provide a Roblox username or numeric user ID, not a URL or path")
    force_username = text.startswith("@")
    candidate = text.lstrip("@").strip()
    if not force_username and candidate.isdigit():
        if len(candidate) > 20 or int(candidate) <= 0:
            raise ValueError(
                f"invalid Roblox user ID {candidate!r}: expected a positive integer of at most 20 digits"
            )
        return "user_id", str(int(candidate))
    if not USERNAME_RE.fullmatch(candidate):
        raise ValueError(
            f"invalid Roblox username {candidate!r}: usernames are 3-20 characters using only letters, "
            "digits or underscores (prefix @ to force username lookup for all-digit names)"
        )
    return "username", candidate


def parse_username_lookup(payload: Any) -> list[dict[str, Any]] | None:
    """Parse users.roblox.com/v1/usernames/users into normalized entries.

    Returns None when the payload shape is unrecognized (so callers may try a
    fallback); returns [] for a recognized response with no matches.
    """
    if isinstance(payload, dict):
        data = payload.get("data")
    elif isinstance(payload, list):
        data = payload
    else:
        return None
    if not isinstance(data, list):
        return None
    users: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        user_id = _as_int(item.get("id"))
        name = _one_line(item.get("name"), 80)
        if user_id is None or user_id <= 0 or not name:
            continue
        users.append({
            "id": user_id,
            "name": name,
            "display_name": _one_line(item.get("displayName"), 80),
            "verified": _optional_bool(item, "hasVerifiedBadge"),
            "requested": _one_line(item.get("requestedUsername"), 80),
        })
    return users


def parse_legacy_lookup(payload: Any) -> dict[str, Any] | None:
    """Parse the legacy api.roblox.com get-by-username response, if usable."""
    if not isinstance(payload, dict):
        return None
    if payload.get("success") is False or payload.get("errorMessage"):
        return None
    user_id = _as_int(payload.get("Id", payload.get("id")))
    name = _one_line(payload.get("Username", payload.get("name")), 80)
    if user_id is None or user_id <= 0 or not name:
        return None
    return {
        "id": user_id,
        "name": name,
        "display_name": _one_line(payload.get("DisplayName", payload.get("displayName")), 80),
        "verified": None,
        "requested": "",
    }


def parse_profile(payload: Any, fallback_id: int) -> dict[str, Any] | None:
    """Normalize users.roblox.com/v1/users/{id}; tolerate missing fields."""
    if not isinstance(payload, dict):
        return None
    name = _one_line(payload.get("name"), 80)
    display_name = _one_line(payload.get("displayName"), 80)
    if not name and not display_name and payload.get("id") is None:
        return None
    user_id = _as_int(payload.get("id"))
    if user_id is None or user_id <= 0:
        user_id = fallback_id
    description_raw = payload.get("description")
    description = _one_line(description_raw, 4000) if isinstance(description_raw, str) else ""
    return {
        "id": user_id,
        "name": name,
        "display_name": display_name,
        "description": description,
        "created": _one_line(payload.get("created"), 40),
        "verified": _optional_bool(payload, "hasVerifiedBadge"),
        "is_banned": _optional_bool(payload, "isBanned"),
        "external_app": _one_line(payload.get("externalAppDisplayName"), 80),
    }


def extract_description_indicators(description: str) -> dict[str, Any]:
    """Extract URL and email-like strings from self-reported profile text."""
    text = _one_line(description, 4000)
    urls: list[str] = []
    for match in _DESC_URL_RE.findall(text):
        candidate = _one_line(match.rstrip(".,;:!?)\"'"), 1000)
        if candidate and candidate.casefold() not in {item.casefold() for item in urls}:
            urls.append(candidate)
    text_without_urls = _DESC_URL_RE.sub(" ", text)
    emails: list[str] = []
    for match in _DESC_EMAIL_RE.findall(text_without_urls):
        candidate = _one_line(match, 120)
        if candidate and candidate.casefold() not in {item.casefold() for item in emails}:
            emails.append(candidate)
    return {
        "urls": urls[:5],
        "emails": emails[:5],
        "url_total": len(urls),
        "email_total": len(emails),
    }


def summarize_avatar(payload: Any, *, max_assets: int = 10) -> dict[str, Any] | None:
    """Summarize the public avatar API response without dumping full asset data."""
    if not isinstance(payload, dict):
        return None
    expected = {
        "scales", "playerAvatarType", "bodyColors", "assets", "defaultAvatar",
        "currentlyWearing", "emotes",
    }
    if not expected.intersection(payload.keys()):
        return None
    scales_raw = payload.get("scales")
    scales: dict[str, str] = {}
    if isinstance(scales_raw, dict):
        for key, value in list(scales_raw.items())[:12]:
            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                scales[_one_line(key, 40)] = _one_line(value, 20)
    colors_raw = payload.get("bodyColors")
    body_colors: dict[str, str] = {}
    if isinstance(colors_raw, dict):
        for key, value in list(colors_raw.items())[:12]:
            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                body_colors[_one_line(key, 40)] = _one_line(value, 20)
    assets_raw = payload.get("assets")
    asset_names: list[str] = []
    if isinstance(assets_raw, list):
        for asset in assets_raw:
            if isinstance(asset, dict):
                name = _one_line(asset.get("name"), 80)
                if name:
                    asset_names.append(name)
    wearing = payload.get("currentlyWearing")
    wearing_count: int | None = None
    if isinstance(wearing, (list, dict)):
        wearing_count = len(wearing)
    emotes = payload.get("emotes")
    emotes_count: int | None = len(emotes) if isinstance(emotes, (list, dict)) else None
    return {
        "avatar_type": _one_line(payload.get("playerAvatarType"), 20),
        "default_avatar": _optional_bool(payload, "defaultAvatar"),
        "scales": scales,
        "body_colors": body_colors,
        "asset_count": len(assets_raw) if isinstance(assets_raw, list) else None,
        "asset_names": asset_names[:max_assets],
        "currently_wearing_count": wearing_count,
        "emotes_count": emotes_count,
    }


def parse_thumbnail(payload: Any) -> tuple[str | None, str]:
    """Return (https imageUrl, state) from a thumbnails.roblox.com response."""
    data = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return None, ""
    item = data[0]
    state = _one_line(item.get("state"), 40)
    url = _one_line(item.get("imageUrl"), 1000)
    if not url:
        return None, state
    try:
        clean = validate_http_url(url, allowed_schemes=("https",))
    except ValueError:
        return None, state
    return clean, state


def parse_count(payload: Any) -> int | None:
    """Parse {"count": N} responses from friends/followers endpoints."""
    if isinstance(payload, dict):
        return _as_count(payload.get("count"))
    return None


def parse_friends(payload: Any, max_items: int) -> dict[str, Any] | None:
    """Parse the public friends list response into normalized entries plus total."""
    data = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(data, list):
        return None
    friends: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        friend_id = _as_int(item.get("id"))
        name = _one_line(item.get("name"), 80)
        if friend_id is None and not name:
            continue
        friends.append({
            "id": friend_id,
            "name": name,
            "display_name": _one_line(item.get("displayName"), 80),
            "verified": _optional_bool(item, "hasVerifiedBadge"),
        })
    return {
        "total": len(friends),
        "friends": friends[:max_items],
        "truncated": len(friends) > max_items,
    }


def parse_groups(payload: Any, max_items: int) -> dict[str, Any] | None:
    """Parse groups.roblox.com/v1/users/{id}/groups/roles memberships."""
    data = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(data, list):
        return None
    memberships: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        group = item.get("group") if isinstance(item.get("group"), dict) else {}
        role = item.get("role") if isinstance(item.get("role"), dict) else {}
        group_id = _as_int(group.get("id"))
        group_name = _one_line(group.get("name"), 80)
        if group_id is None and not group_name:
            continue
        primary = item.get("isPrimaryGroup", item.get("isPrimary"))
        memberships.append({
            "group_id": group_id,
            "group_name": group_name,
            "role_name": _one_line(role.get("name"), 80),
            "role_rank": _as_int(role.get("rank")),
            "member_count": _as_count(group.get("memberCount")),
            "primary": primary if isinstance(primary, bool) else None,
        })
    return {
        "total": len(memberships),
        "memberships": memberships[:max_items],
        "truncated": len(memberships) > max_items,
    }


def parse_games(payload: Any, max_items: int) -> dict[str, Any] | None:
    """Parse games.roblox.com/v2/users/{id}/games into public creation summaries."""
    data = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(data, list):
        return None
    pagination = payload.get("pagination") if isinstance(payload, dict) else None
    has_next: bool | None = None
    if isinstance(pagination, dict):
        flag = pagination.get("hasNextPage")
        has_next = flag if isinstance(flag, bool) else None
    games: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        universe_id = _as_int(item.get("id"))
        name = _one_line(item.get("name"), 80)
        if universe_id is None and not name:
            continue
        root = item.get("rootPlace") if isinstance(item.get("rootPlace"), dict) else {}
        place_id = _as_int(root.get("id"))
        if place_id is None:
            place_id = _as_int(item.get("rootPlaceId"))
        games.append({
            "universe_id": universe_id,
            "place_id": place_id if place_id is not None and place_id > 0 else None,
            "name": name,
            "description": _one_line(item.get("description"), 500),
            "place_visits": _as_count(item.get("placeVisits")),
            "created": _one_line(item.get("created"), 40),
            "updated": _one_line(item.get("updated"), 40),
        })
    return {
        "total": len(games),
        "games": games[:max_items],
        "truncated": len(games) > max_items,
        "has_next_page": has_next,
    }


def parse_presence(payload: Any, user_id: int) -> dict[str, Any] | None:
    """Parse presence.roblox.com/v1/presence/users for one user ID."""
    if not isinstance(payload, dict):
        return None
    entries = payload.get("userPresences")
    if not isinstance(entries, list):
        return None
    selected: dict[str, Any] | None = None
    for entry in entries:
        if isinstance(entry, dict) and _as_int(entry.get("userId")) == user_id:
            selected = entry
            break
    if selected is None:
        for entry in entries:
            if isinstance(entry, dict):
                selected = entry
                break
    if selected is None:
        return None
    presence_type = _as_int(selected.get("userPresenceType"))
    if presence_type is not None:
        label = _PRESENCE_LABELS.get(presence_type, f"Unknown type {presence_type}")
    else:
        label = "Unknown"
    return {
        "user_id": _as_int(selected.get("userId")) or user_id,
        "presence_type": presence_type,
        "presence_label": label,
        "last_location": _one_line(selected.get("lastLocation"), 120),
        "place_id": _as_int(selected.get("placeId")),
        "root_place_id": _as_int(selected.get("rootPlaceId")),
        "game_id": _one_line(selected.get("gameId"), 80),
        "universe_id": _as_int(selected.get("universeId")),
        "last_online": _one_line(selected.get("lastOnline"), 40),
    }


# -- module --------------------------------------------------------------------
class RobloxModule(OSINTModule):
    """Enrich a public Roblox account from official unauthenticated Web APIs."""

    key = "roblox"
    name = "ROBLOX PROFILE INTEL"
    description = (
        "Resolve a public Roblox username or user ID and enrich it with profile, avatar, "
        "friends/followers, groups and public creations via official public APIs. Presence is opt-in."
    )
    category = "identity"
    target_label = "ROBLOX USERNAME OR USER ID"
    option_help: dict[str, str] = {
        "include_groups": "Fetch public group memberships and roles (default: true).",
        "include_games": "Fetch public experiences/creations (default: true).",
        "include_friends": "Fetch public friends list/count and follower/following counts (default: true).",
        "include_presence": "Opt-in best-effort anonymous presence snapshot from a legacy cookie-auth "
                            "endpoint; privacy-sensitive and disabled by default.",
        "max_items": "Maximum number of friends/groups/games to list and record, 1-50 (default: 25).",
    }
    order = 70

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Resolve and enrich a Roblox target using only public API data."""
        raw_target = strip_ansi("" if target is None else str(target)).strip()
        res = self.result(raw_target)
        opts = options if isinstance(options, dict) else {}
        try:
            kind, value = parse_target(raw_target)
        except ValueError as exc:
            return res.fail(str(exc))
        try:
            return self._enrich(ctx, res, kind, value, raw_target, opts)
        except Exception as exc:  # noqa: BLE001 - run() must never raise
            res.error(f"roblox module: unexpected {type(exc).__name__}: {_error_text(exc)}")
            return res

    # -- resolution ------------------------------------------------------------
    def _resolve_username(
        self, ctx: ModuleContext, username: str, res: ModuleResult
    ) -> tuple[dict[str, Any] | None, str]:
        """Resolve a username via the official API, with a labelled legacy fallback."""
        official_note = ""
        try:
            payload = ctx.http.post_json(
                USERNAME_LOOKUP_URL,
                {"usernames": [username], "excludeBannedUsers": False},
            )
            users = parse_username_lookup(payload)
            if users is None:
                official_note = "official lookup returned an unexpected response shape"
            elif not users:
                res.fail(f"Roblox user not found: {username} (users.roblox.com returned no match)")
                return None, ""
            else:
                user = users[0]
                if user.get("requested") and user["requested"].casefold() != user["name"].casefold():
                    user["previous_username"] = user["requested"]
                return user, "Roblox Users API"
        except Exception as exc:  # noqa: BLE001 - fallback covers transport/HTTP errors
            official_note = f"official lookup failed: {_error_text(exc)}"

        # Official endpoint failed or returned an unexpected shape: legacy fallback.
        try:
            legacy_url = f"{LEGACY_LOOKUP_URL}?username={quote(username, safe='')}"
            legacy_payload = ctx.http.get_json(legacy_url)
        except Exception as exc:  # noqa: BLE001
            res.fail(
                f"Roblox user lookup failed for {username!r}: {official_note}; "
                f"legacy fallback failed: {_error_text(exc)}"
            )
            return None, ""
        user = parse_legacy_lookup(legacy_payload)
        if user is None:
            res.fail(
                f"Roblox user not found: {username} ({official_note}; legacy fallback returned no match)"
            )
            return None, ""
        res.error(
            f"Roblox Users API username lookup: {official_note}; used legacy api.roblox.com fallback"
        )
        return user, _LEGACY_SOURCE

    def _collect_count(
        self, ctx: ModuleContext, res: ModuleResult, label: str, url: str, source: str
    ) -> tuple[int | None, str]:
        """Fetch a count endpoint; return (count, section-note) with source isolation."""
        try:
            payload = ctx.http.get_json(url)
        except Exception as exc:  # noqa: BLE001
            if _is_restricted(exc):
                return None, f"{label}: not publicly visible (HTTP {_status_code(exc)}; privacy-restricted)."
            res.error(f"{source} ({label.lower()}): {_error_text(exc)}")
            return None, f"{label}: unavailable (see errors)."
        count = parse_count(payload)
        if count is None:
            return None, f"{label}: endpoint returned an unexpected shape (skipped)."
        return count, ""

    # -- enrichment ------------------------------------------------------------
    def _enrich(
        self,
        ctx: ModuleContext,
        res: ModuleResult,
        kind: str,
        value: str,
        raw_target: str,
        opts: dict[str, Any],
    ) -> ModuleResult:
        """Collect every enabled public source and assemble sections/findings."""
        include_groups = _option_bool(opts, "include_groups", True)
        include_games = _option_bool(opts, "include_games", True)
        include_friends = _option_bool(opts, "include_friends", True)
        include_presence = _option_bool(opts, "include_presence", False)
        max_items = _option_int(opts, "max_items", 25, low=1, high=50)

        # 1. Resolve the target to a user ID.
        lookup: dict[str, Any] | None = None
        requested_username = ""
        if kind == "user_id":
            user_id = int(value)
            resolution_source = "operator-supplied numeric user ID"
            lookup_origin = "user_id"
        else:
            requested_username = value
            lookup, resolution_source = self._resolve_username(ctx, requested_username, res)
            if lookup is None:
                return res
            user_id = int(lookup["id"])
            lookup_origin = "legacy" if resolution_source == _LEGACY_SOURCE else "official"

        profile_url = PROFILE_URL_TEMPLATE.format(user_id=user_id)

        # 2. Public profile.
        profile: dict[str, Any] | None = None
        try:
            payload = ctx.http.get_json(f"{USERS_API}/{user_id}")
            profile = parse_profile(payload, user_id)
            if profile is None:
                res.error("Roblox Users API profile: unexpected response shape")
        except Exception as exc:  # noqa: BLE001
            if _status_code(exc) == 404 and kind == "user_id":
                return res.fail(
                    f"Roblox user not found: {user_id} (users.roblox.com returned HTTP 404; "
                    "if this is an all-digit username, prefix it with @)"
                )
            res.error(f"Roblox Users API profile: {_error_text(exc)}")
        profile_ok = profile is not None

        username = ""
        display_name = ""
        if profile is not None:
            username = profile["name"] or _one_line((lookup or {}).get("name"), 80)
            display_name = profile["display_name"] or _one_line((lookup or {}).get("display_name"), 80)
        elif lookup is not None:
            username = _one_line(lookup.get("name"), 80)
            display_name = _one_line(lookup.get("display_name"), 80)
        confirmed = profile_ok or lookup is not None

        # 3. IDENTITY section + core findings.
        identity_lines: list[str] = []
        if kind == "user_id":
            identity_lines.append(f"Target interpreted as numeric user ID: {user_id}")
        elif lookup_origin == "official":
            identity_lines.append("Username lookup: official Roblox Users API (previous usernames checked).")
        else:
            identity_lines.append(f"Username lookup: {_LEGACY_SOURCE} (labelled fallback).")
        identity_lines.append(f"Roblox user ID: {user_id}")
        identity_lines.append(f"Roblox username: {username or '(not returned)'}")
        if display_name:
            identity_lines.append(f"Display name: {display_name}")
        identity_lines.append(f"Public profile URL: {profile_url}")
        if requested_username and username and requested_username.casefold() != username.casefold():
            identity_lines.append(
                f"Requested username {requested_username!r} resolved to current username {username!r} "
                "(the lookup endpoint also checks previous usernames)."
            )
        if lookup and username and lookup.get("name") and lookup["name"].casefold() != username.casefold():
            identity_lines.append(
                f"Username lookup returned {lookup['name']!r} but the profile API reports {username!r}."
            )
        identity_lines.append(
            "Source scope: unauthenticated public Roblox Web APIs only; no cookies, tokens, or privacy bypass."
        )
        res.add_section("IDENTITY", identity_lines)

        if username:
            if profile_ok:
                username_source, username_confidence = "Roblox Users API", "high"
            else:
                username_source = resolution_source
                username_confidence = "high" if lookup_origin == "official" else "medium"
            res.add_finding(
                "username", username, username_source, confidence=username_confidence,
                detail=f"Roblox username for user ID {user_id}",
            )
        if (
            lookup_origin == "official"
            and requested_username
            and username
            and requested_username.casefold() != username.casefold()
        ):
            res.add_finding(
                "username", requested_username, "Roblox Users API (username lookup)",
                confidence="medium",
                detail=(
                    f"requested username maps to current username {username} (user ID {user_id}); "
                    "likely a previous username, not independently verified"
                ),
            )
        if display_name and display_name.casefold() != username.casefold():
            if profile_ok:
                display_source, display_confidence = "Roblox Users API", "high"
            else:
                display_source = resolution_source
                display_confidence = "high" if lookup_origin == "official" else "medium"
            res.add_finding(
                "person", display_name, display_source, confidence=display_confidence,
                detail=f"Roblox display name for user ID {user_id} (user-settable; not unique)",
            )
        if confirmed:
            res.add_finding(
                "url", profile_url, "Roblox Users API", confidence="high",
                detail="public Roblox profile URL",
            )
        else:
            res.add_finding(
                "url", profile_url, "operator-supplied user ID (unconfirmed)", confidence="medium",
                detail="Roblox profile URL constructed from the supplied user ID; profile API did not confirm it",
            )
        res.add_finding(
            "note", f"Roblox user ID {user_id}", resolution_source,
            confidence="high" if confirmed else "medium",
            detail="numeric Roblox account identifier",
        )

        # 4. PROFILE section + self-reported description observations.
        profile_lines: list[str] = []
        indicators: dict[str, Any] = {"urls": [], "emails": [], "url_total": 0, "email_total": 0}
        if profile is None:
            profile_lines.append("Public profile API data unavailable (see errors).")
            if lookup is not None:
                profile_lines.append(
                    "Identity above comes from the username lookup; profile fields were not retrieved."
                )
        else:
            if profile["id"] != user_id:
                profile_lines.append(
                    f"Note: profile API returned id {profile['id']} for requested id {user_id}; "
                    "the requested id is used for URLs."
                )
            description = profile["description"]
            if description:
                suffix = "…" if len(description) > 600 else ""
                profile_lines.append(f"Description (self-reported, untrusted): {description[:600]}{suffix}")
                indicators = extract_description_indicators(description)
                if indicators["url_total"]:
                    profile_lines.append(
                        f"Description contains {indicators['url_total']} URL(s); links are self-reported "
                        "and not verified by this module."
                    )
                    for link in indicators["urls"]:
                        profile_lines.append(f"Link in description: {link}")
                        res.add_finding(
                            "url", link, _DESCRIPTION_SOURCE, confidence="low",
                            detail="link extracted from self-reported Roblox profile description; not verified",
                        )
                if indicators["email_total"]:
                    profile_lines.append(
                        f"Description contains {indicators['email_total']} email-like string(s); "
                        "self-reported and not verified."
                    )
                    for email_value in indicators["emails"]:
                        profile_lines.append(f"Email-like string in description: {email_value}")
                        res.add_finding(
                            "email", email_value, _DESCRIPTION_SOURCE, confidence="low",
                            detail="email-like string in self-reported Roblox profile description; not verified",
                        )
                if not indicators["url_total"] and not indicators["email_total"]:
                    profile_lines.append(
                        "Description contains no URL or email-like strings (pattern check only)."
                    )
            else:
                profile_lines.append("Description: (empty or not returned)")
            profile_lines.append(f"Account created: {profile['created'] or 'not reported'}")
            flags = (
                ("Verified badge", profile["verified"]),
                ("Banned", profile["is_banned"]),
            )
            for label, field_value in flags:
                if field_value is None:
                    rendered = "not reported"
                else:
                    rendered = "yes" if field_value else "no"
                profile_lines.append(f"{label}: {rendered}")
            if profile["external_app"]:
                profile_lines.append(f"External app display name: {profile['external_app']}")
        res.add_section("PROFILE", profile_lines)

        # 5. AVATAR section (appearance summary + public thumbnail URLs).
        avatar_lines: list[str] = []
        avatar_summary: dict[str, Any] | None = None
        try:
            payload = ctx.http.get_json(f"{AVATAR_API}/{user_id}/avatar")
            avatar_summary = summarize_avatar(payload, max_assets=min(max_items, 10))
            if avatar_summary is None:
                res.error("Roblox Avatar API: unexpected response shape")
        except Exception as exc:  # noqa: BLE001
            res.error(f"Roblox Avatar API: {_error_text(exc)}")
        if avatar_summary is None:
            avatar_lines.append("Avatar appearance data unavailable (see errors).")
        else:
            avatar_type = avatar_summary["avatar_type"] or "not reported"
            default_flag = avatar_summary["default_avatar"]
            if default_flag is None:
                default_text = "not reported"
            else:
                default_text = "yes" if default_flag else "no"
            avatar_lines.append(f"Avatar type: {avatar_type}; default avatar outfit: {default_text}")
            if avatar_summary["scales"]:
                scales_text = ", ".join(f"{key}={val}" for key, val in avatar_summary["scales"].items())
                avatar_lines.append(f"Scales: {truncate(scales_text, 300)}")
            else:
                avatar_lines.append("Scales: not reported")
            if avatar_summary["body_colors"]:
                colors_text = ", ".join(
                    f"{key}={val}" for key, val in avatar_summary["body_colors"].items()
                )
                avatar_lines.append(f"Body colors: {truncate(colors_text, 300)}")
            else:
                avatar_lines.append("Body colors: not reported")
            asset_count = avatar_summary["asset_count"]
            avatar_lines.append(
                f"Wardrobe assets: {asset_count if asset_count is not None else 'not reported'}"
            )
            if avatar_summary["asset_names"]:
                names = "; ".join(avatar_summary["asset_names"])
                extra = ""
                if asset_count is not None and asset_count > len(avatar_summary["asset_names"]):
                    extra = f" (+{asset_count - len(avatar_summary['asset_names'])} more)"
                avatar_lines.append(
                    f"Asset names (first {len(avatar_summary['asset_names'])}): "
                    f"{truncate(names, 350)}{extra}"
                )
            if avatar_summary["currently_wearing_count"] is not None:
                avatar_lines.append(
                    f"Currently wearing entries: {avatar_summary['currently_wearing_count']}"
                )
            if avatar_summary["emotes_count"] is not None:
                avatar_lines.append(f"Emotes defined: {avatar_summary['emotes_count']}")
            avatar_lines.append(
                "Avatar data is public; equipped items are player-selected and not independently verified."
            )

        images: dict[str, str | None] = {"headshot": None, "full_body": None}
        thumbnail_specs = (
            (
                "headshot",
                f"{THUMBNAIL_HEADSHOT_URL}?userIds={user_id}&size=420x420&format=Png&isCircular=true",
                "Headshot image (420x420 PNG, circular)",
                "avatar headshot",
            ),
            (
                "full_body",
                f"{THUMBNAIL_AVATAR_URL}?userIds={user_id}&size=420x420&format=Png&isCircular=false",
                "Full-body avatar image (420x420 PNG)",
                "avatar full-body",
            ),
        )
        for key, url, label, detail in thumbnail_specs:
            try:
                payload = ctx.http.get_json(url)
                image_url, state = parse_thumbnail(payload)
            except Exception as exc:  # noqa: BLE001
                res.error(f"Roblox Thumbnails API ({detail}): {_error_text(exc)}")
                avatar_lines.append(f"{label}: not retrieved (see errors)")
                continue
            if image_url:
                images[key] = image_url
                avatar_lines.append(f"{label}: {image_url}")
                res.add_finding(
                    "url", image_url, "Roblox Thumbnails API", confidence="high",
                    detail=f"public Roblox {detail} CDN URL for user ID {user_id}",
                )
            else:
                state_text = f" (state: {state})" if state else ""
                avatar_lines.append(f"{label}: not available{state_text}")
        res.add_section("AVATAR", avatar_lines)

        # 6. SOCIAL / GROUPS section.
        social_lines: list[str] = []
        friends_raw: dict[str, Any] | None = None
        groups_raw: dict[str, Any] | None = None
        if include_friends:
            friends_raw = {
                "list": [],
                "list_total": None,
                "count": None,
                "followers_count": None,
                "following_count": None,
            }
            friends_summary: dict[str, Any] | None = None
            try:
                payload = ctx.http.get_json(f"{FRIENDS_API}/{user_id}/friends")
                friends_summary = parse_friends(payload, max_items)
                if friends_summary is None:
                    res.error("Roblox Friends API friends list: unexpected response shape")
                    social_lines.append("Friends list: unexpected response shape (skipped).")
            except Exception as exc:  # noqa: BLE001
                if _is_restricted(exc):
                    social_lines.append(
                        f"Friends list is not publicly visible (HTTP {_status_code(exc)}; privacy-restricted)."
                    )
                else:
                    res.error(f"Roblox Friends API friends list: {_error_text(exc)}")
                    social_lines.append("Friends list unavailable (see errors).")
            if friends_summary is not None:
                total = friends_summary["total"]
                friends_raw["list"] = friends_summary["friends"]
                friends_raw["list_total"] = total
                social_lines.append(
                    f"Friends list returned: {human_int(total)} account(s) (showing up to {max_items})."
                )
                if total == 0:
                    social_lines.append(
                        "Friends list is empty (no friends, or hidden by the user's privacy settings)."
                    )
                for friend in friends_summary["friends"]:
                    name = friend["name"] or "(name not returned)"
                    ident = (
                        f"user ID {friend['id']}" if friend["id"] is not None else "user ID not returned"
                    )
                    display = f" / display name {friend['display_name']}" if friend["display_name"] else ""
                    social_lines.append(f"Friend: {name}{display} ({ident})")
                    if friend["name"]:
                        res.add_finding(
                            "username", friend["name"], "Roblox Friends API", confidence="high",
                            detail=f"public friend of Roblox user ID {user_id} ({ident})",
                        )
                if friends_summary["truncated"]:
                    social_lines.append(
                        f"Friends list truncated to {max_items}; adjust max_items to list more."
                    )

            count, note = self._collect_count(
                ctx, res, "Friends count", f"{FRIENDS_API}/{user_id}/friends/count",
                "Roblox Friends API",
            )
            if count is not None:
                friends_raw["count"] = count
                social_lines.append(f"Friends count: {human_int(count)}")
                if friends_summary is not None and count != friends_summary["total"]:
                    social_lines.append(
                        f"Note: the friends list returned {human_int(friends_summary['total'])} entries "
                        f"while the count endpoint reports {human_int(count)} "
                        "(the list may be privacy-filtered or capped)."
                    )
            elif note:
                social_lines.append(note)

            for raw_key, label, path in (
                ("followers_count", "Followers count", "followers/count"),
                ("following_count", "Following count", "followings/count"),
            ):
                count, note = self._collect_count(
                    ctx, res, label, f"{FRIENDS_API}/{user_id}/{path}", "Roblox Friends API"
                )
                if count is not None:
                    friends_raw[raw_key] = count
                    social_lines.append(f"{label}: {human_int(count)}")
                elif note:
                    social_lines.append(note)
            social_lines.append(
                "Follower/following user lists are not enumerated by this module (counts only)."
            )

        if include_groups:
            groups_summary: dict[str, Any] | None = None
            try:
                payload = ctx.http.get_json(f"{GROUPS_API}/{user_id}/groups/roles")
                groups_summary = parse_groups(payload, max_items)
                if groups_summary is None:
                    res.error("Roblox Groups API: unexpected response shape")
                    social_lines.append("Group memberships: unexpected response shape (skipped).")
            except Exception as exc:  # noqa: BLE001
                if _is_restricted(exc):
                    social_lines.append(
                        f"Group memberships are not publicly visible "
                        f"(HTTP {_status_code(exc)}; privacy-restricted)."
                    )
                else:
                    res.error(f"Roblox Groups API: {_error_text(exc)}")
                    social_lines.append("Group memberships unavailable (see errors).")
            if groups_summary is not None:
                total = groups_summary["total"]
                groups_raw = {
                    "total": total,
                    "memberships": groups_summary["memberships"],
                    "truncated": groups_summary["truncated"],
                }
                social_lines.append(
                    f"Group memberships returned: {human_int(total)} (showing up to {max_items})."
                )
                if total == 0:
                    social_lines.append(
                        "No group memberships returned (the user may have none, "
                        "or visibility may be restricted)."
                    )
                for item in groups_summary["memberships"]:
                    group_name = (
                        item["group_name"]
                        or f"(group name not returned; ID {item['group_id']})"
                    )
                    group_id_text = (
                        str(item["group_id"]) if item["group_id"] is not None else "not returned"
                    )
                    role_text = item["role_name"] or "role not returned"
                    rank_text = (
                        f" (rank {item['role_rank']})" if item["role_rank"] is not None else ""
                    )
                    members_text = (
                        f"; members: {human_int(item['member_count'])}"
                        if item["member_count"] is not None
                        else ""
                    )
                    primary_text = "; primary group" if item["primary"] is True else ""
                    line = (
                        f"Group: {group_name} (ID {group_id_text}) — role: {role_text}{rank_text}"
                        f"{members_text}{primary_text}"
                    )
                    social_lines.append(truncate(line, 300))
                    detail_parts = [f"Roblox group ID {group_id_text}", f"role: {role_text}"]
                    if item["role_rank"] is not None:
                        detail_parts.append(f"rank {item['role_rank']}")
                    if item["member_count"] is not None:
                        detail_parts.append(f"members: {item['member_count']}")
                    if item["primary"] is True:
                        detail_parts.append("primary group")
                    res.add_finding(
                        "org",
                        item["group_name"] or f"Roblox group {group_id_text}",
                        "Roblox Groups API",
                        confidence="high",
                        detail=(
                            f"public group membership of user ID {user_id}; " + "; ".join(detail_parts)
                        ),
                    )
                if groups_summary["truncated"]:
                    social_lines.append(
                        f"Group memberships truncated to {max_items}; adjust max_items to list more."
                    )

        if include_friends or include_groups:
            social_lines.append(
                "Public social data only; privacy-restricted responses are noted above, not bypassed."
            )
            res.add_section("SOCIAL / GROUPS", social_lines)

        # 7. PUBLIC CREATIONS section.
        games_raw: dict[str, Any] | None = None
        if include_games:
            creation_lines: list[str] = []
            page_limit = _games_page_limit(max_items)
            games_payload: Any = None
            try:
                games_payload = ctx.http.get_json(
                    f"{GAMES_API}/{user_id}/games"
                    f"?accessFilter=Public&limit={page_limit}&sortOrder=Desc"
                )
            except Exception as exc:  # noqa: BLE001
                if _status_code(exc) == 400:
                    # Some API versions document accessFilter as the integer enum 1=Public.
                    try:
                        games_payload = ctx.http.get_json(
                            f"{GAMES_API}/{user_id}/games"
                            f"?accessFilter=1&limit={page_limit}&sortOrder=Desc"
                        )
                    except Exception as retry_exc:  # noqa: BLE001
                        if _is_restricted(retry_exc):
                            creation_lines.append(
                                "Public creations are not publicly visible "
                                f"(HTTP {_status_code(retry_exc)}; privacy-restricted)."
                            )
                        else:
                            res.error(f"Roblox Games API: {_error_text(retry_exc)}")
                            creation_lines.append("Public creations unavailable (see errors).")
                elif _is_restricted(exc):
                    creation_lines.append(
                        f"Public creations are not publicly visible "
                        f"(HTTP {_status_code(exc)}; privacy-restricted)."
                    )
                else:
                    res.error(f"Roblox Games API: {_error_text(exc)}")
                    creation_lines.append("Public creations unavailable (see errors).")
            if games_payload is not None:
                games_summary = parse_games(games_payload, max_items)
                if games_summary is None:
                    res.error("Roblox Games API: unexpected response shape")
                    creation_lines.append("Public creations: unexpected response shape (skipped).")
                else:
                    total = games_summary["total"]
                    games_raw = {
                        "returned": total,
                        "games": games_summary["games"],
                        "truncated": games_summary["truncated"],
                        "has_next_page": games_summary["has_next_page"],
                    }
                    creation_lines.append(
                        f"Public experiences returned: {human_int(total)} (showing up to {max_items})."
                    )
                    if total == 0:
                        creation_lines.append("No public experiences listed for this user.")
                    for game in games_summary["games"]:
                        name = game["name"] or "(name not returned)"
                        universe_text = (
                            str(game["universe_id"])
                            if game["universe_id"] is not None
                            else "not returned"
                        )
                        parts = [f"Game: {name} (universe ID {universe_text})"]
                        if game["place_id"] is not None:
                            parts.append(f"place ID {game['place_id']}")
                        if game["place_visits"] is not None:
                            parts.append(f"visits: {human_int(game['place_visits'])}")
                        if game["created"]:
                            parts.append(f"created: {game['created']}")
                        if game["updated"]:
                            parts.append(f"updated: {game['updated']}")
                        game_url = ""
                        if game["place_id"] is not None:
                            game_url = f"https://www.roblox.com/games/{game['place_id']}"
                            parts.append(f"URL: {game_url}")
                        creation_lines.append(truncate(" | ".join(parts), 320))
                        if game_url:
                            res.add_finding(
                                "url", game_url, "Roblox Games API", confidence="high",
                                detail=(
                                    f"public Roblox experience URL for user ID {user_id}: "
                                    f"{truncate(name, 80)}"
                                ),
                            )
                    if games_summary["truncated"]:
                        creation_lines.append(
                            f"Public creations truncated to {max_items}; adjust max_items to list more."
                        )
                    if games_summary["has_next_page"]:
                        creation_lines.append(
                            f"API reports more public creations beyond this first page "
                            f"(requested limit {page_limit})."
                        )
            res.add_section("PUBLIC CREATIONS", creation_lines)

        # 8. PRESENCE section.
        presence: dict[str, Any] | None = None
        if include_presence:
            presence_lines: list[str] = []
            presence_lines.append(
                "Source note: presence.roblox.com is a legacy cookie-auth endpoint per Roblox docs; this "
                "module makes only an anonymous best-effort request (no cookies or tokens) and labels the result."
            )
            snapshot = utc_iso()
            presence_payload: Any = None
            try:
                presence_payload = ctx.http.post_json(PRESENCE_API, {"userIds": [user_id]})
            except Exception as exc:  # noqa: BLE001
                if _status_code(exc) in {400, 401, 403}:
                    presence_lines.append(
                        f"Presence: requires auth or is unavailable anonymously; skipped "
                        f"(HTTP {_status_code(exc)}; legacy cookie-auth endpoint, no cookies sent)."
                    )
                else:
                    res.error(f"Roblox Presence API: {_error_text(exc)}")
                    presence_lines.append("Presence snapshot unavailable (see errors).")
            if presence_payload is not None:
                presence = parse_presence(presence_payload, user_id)
                if presence is None:
                    presence_lines.append(
                        "No presence data returned for this user "
                        "(empty or unexpected response from the best-effort anonymous request)."
                    )
                else:
                    type_text = (
                        str(presence["presence_type"])
                        if presence["presence_type"] is not None
                        else "not returned"
                    )
                    presence_lines.append(f"Presence snapshot (UTC): {snapshot}")
                    presence_lines.append(
                        f"Presence: {presence['presence_label']} (type {type_text})"
                    )
                    if presence["last_online"]:
                        presence_lines.append(f"Last online: {presence['last_online']}")
                    if presence["last_location"]:
                        presence_lines.append(
                            f"Last location: {presence['last_location']} "
                            "(in-game/activity label reported by Roblox presence; not a real-world location)"
                        )
                    if presence["place_id"] is not None:
                        presence_lines.append(f"Place ID: {presence['place_id']}")
                    if presence["root_place_id"] is not None:
                        presence_lines.append(f"Root place ID: {presence['root_place_id']}")
                    if presence["universe_id"] is not None:
                        presence_lines.append(f"Universe ID: {presence['universe_id']}")
                    if presence["game_id"]:
                        presence_lines.append(f"Game instance ID: {presence['game_id']}")
                    presence_lines.append(
                        "Presence is a best-effort point-in-time snapshot from a legacy endpoint; "
                        "Roblox may require authentication for some users, data may be hidden by "
                        "privacy settings, and the value can change immediately."
                    )
                    if presence["last_location"]:
                        res.add_finding(
                            "location", presence["last_location"], "Roblox Presence API",
                            confidence="medium",
                            detail=(
                                f"in-game/activity label from the public Roblox presence snapshot "
                                f"of user ID {user_id}; not a real-world location"
                            ),
                        )
            res.add_section("PRESENCE", presence_lines)

        # 9. PIVOTS section.
        pivot_lines = [
            f"Profile: {profile_url}",
            f"Avatar page: https://www.roblox.com/users/{user_id}/avatar",
            f"Friends page: https://www.roblox.com/users/{user_id}/friends",
            f"Creations page: https://www.roblox.com/users/{user_id}/creations",
            "These public Roblox web pages are derived from the resolved user ID and were not fetched here.",
            "Method: unauthenticated public Roblox Web APIs only; no cookies, auth tokens, CSRF handling, "
            "or private endpoints.",
            "Not queried: inventory, badges, trading, premium status, or other account-held data.",
        ]
        if not include_presence:
            pivot_lines.append(
                "Presence not queried by default (privacy-sensitive legacy cookie-auth endpoint); "
                "pass include_presence=true for an anonymous best-effort attempt."
            )
        res.add_section("PIVOTS", pivot_lines)

        res.raw.update({
            "target_input": raw_target,
            "target_kind": kind,
            "resolution_source": resolution_source,
            "user_id": user_id,
            "username": username,
            "display_name": display_name,
            "profile_url": profile_url,
            "identity_confirmed": confirmed,
            "username_lookup": lookup,
            "profile": profile,
            "description_indicators": indicators,
            "avatar": avatar_summary,
            "images": images,
            "friends": friends_raw,
            "groups": groups_raw,
            "games": games_raw,
            "presence": presence,
            "options": {
                "include_groups": include_groups,
                "include_games": include_games,
                "include_friends": include_friends,
                "include_presence": include_presence,
                "max_items": max_items,
            },
        })
        return res


MODULE = RobloxModule()
