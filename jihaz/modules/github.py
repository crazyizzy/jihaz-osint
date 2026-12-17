"""GITHUB module: public GitHub REST API profile, social graph, keys and events.

All requests go to ``https://api.github.com`` via ``ctx.http`` with the URL in
the path (never the HTML site), ``Accept: application/vnd.github+json`` and
``X-GitHub-Api-Version: 2022-11-28``. ``config.github_token`` is used as a
Bearer token when present. Commit identities are self-reported git metadata;
the activity/timezone section is explicitly a low-confidence heuristic based
on event delivery timestamps.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from .. import util
from .base import ModuleContext, ModuleResult, OSINTModule

API = "https://api.github.com"
API_VERSION = "2022-11-28"
GH_USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")

_BOOL_TRUE = {"1", "true", "yes", "on", "y"}
_BOOL_FALSE = {"0", "false", "no", "off", "n", ""}
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_STATUS_RE = re.compile(r"\bHTTP\s+(\d{3})\b")
_AUTOMATION_EMAILS = frozenset({
    "noreply@github.com",
    "actions@github.com",
    "github-actions[bot]@users.noreply.github.com",
})
_NOREPLY_SUFFIX = "@users.noreply.github.com"
_BOT_NAMES = frozenset({"github", "github-actions", "github-actions[bot]", "dependabot[bot]"})
_MIN_CHRONINT_EVENTS = 10


# -- helpers ------------------------------------------------------------------
def _opt_bool(value: Any, default: bool) -> bool:
    """Parse a possibly string option value as a boolean."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in _BOOL_TRUE:
        return True
    if text in _BOOL_FALSE:
        return False
    return default


def _opt_int(value: Any, default: int, lo: int, hi: int) -> int:
    """Parse an integer option and clamp it to [lo, hi]."""
    if value is None:
        return default
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, number))


def _exc_status(exc: BaseException) -> int | None:
    """Return an HTTP status code carried by an exception, when available."""
    for attr in ("status", "code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and 100 <= value <= 599:
            return value
    match = _STATUS_RE.search(str(exc))
    return int(match.group(1)) if match else None


def _clean_url(raw: Any) -> str:
    """Return a validated HTTPS URL (upgrading http://) or '' for unsafe values."""
    text = util.strip_ansi("" if raw is None else raw).strip()
    if not text or any(ch.isspace() for ch in text):
        return ""
    if text.startswith("//"):
        text = "https:" + text
    if not _URL_SCHEME_RE.match(text):
        text = "https://" + text.lstrip("/")
    try:
        url = util.validate_http_url(text, allowed_schemes=("http", "https"))
    except ValueError:
        return ""
    if url.lower().startswith("http://"):
        url = "https://" + url[7:]
    return url


def _add_finding(
    res: ModuleResult,
    seen: set[tuple[str, str, str]],
    etype: str,
    value: Any,
    source: str,
    *,
    confidence: str = "medium",
    detail: str = "",
) -> None:
    """Add a finding once per (etype, value, source)."""
    text = "" if value is None else str(value).strip()
    if not text:
        return
    key = (etype, text, source)
    if key in seen:
        return
    seen.add(key)
    res.add_finding(etype, text, source, confidence=confidence, detail=detail)


def _epoch_to_utc(value: Any) -> str:
    """Format an epoch-seconds value as an ISO-8601 UTC string, or ''."""
    if value is None or isinstance(value, bool):
        return ""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return ""
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _iso_hour(value: Any) -> int | None:
    """Return the UTC hour (0-23) of an ISO-8601 timestamp, or None."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).hour


# -- pure parsing helpers -----------------------------------------------------
def parse_rate_limit(data: Any) -> dict[str, Any]:
    """Extract core rate-limit fields from a GET /rate_limit response."""
    if not isinstance(data, dict):
        return {}
    core: Any = None
    resources = data.get("resources")
    if isinstance(resources, dict) and isinstance(resources.get("core"), dict):
        core = resources["core"]
    elif isinstance(data.get("rate"), dict):
        core = data["rate"]
    if not isinstance(core, dict):
        return {}
    info: dict[str, Any] = {}
    for key in ("limit", "remaining", "used", "reset"):
        value = core.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            info[key] = value
    if "reset" in info:
        info["reset_iso"] = _epoch_to_utc(info["reset"])
    return info


def rank_repositories(repos: list[Any], limit: int = 10) -> list[dict[str, Any]]:
    """Order repositories by stars, then forks, then name; return the top ``limit``."""
    def score(repo: dict[str, Any]) -> tuple[int, int, str]:
        stars = repo.get("stargazers_count")
        forks = repo.get("forks_count")
        stars = stars if isinstance(stars, int) else 0
        forks = forks if isinstance(forks, int) else 0
        return (-stars, -forks, str(repo.get("name") or "").lower())

    return sorted((repo for repo in repos if isinstance(repo, dict)), key=score)[:limit]


def ssh_key_metadata(key_item: dict[str, Any]) -> tuple[str, str]:
    """Return (key type, SHA256 fingerprint) for an SSH key; never the key text."""
    if not isinstance(key_item, dict):
        return "", ""
    parts = str(key_item.get("key") or "").strip().split()
    if not parts:
        return "", ""
    key_type = parts[0]
    if len(parts) < 2:
        return key_type, ""
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (ValueError, binascii.Error):
        return key_type, ""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return key_type, f"SHA256:{digest}"


def extract_push_identities(events: list[Any]) -> dict[str, Any]:
    """Extract commit-author emails/names and event metadata from public events."""
    emails: dict[str, dict[str, Any]] = {}
    names: dict[str, int] = {}
    repos: dict[str, int] = {}
    type_counts: dict[str, int] = {}
    hours: list[int] = []
    commits_total = 0
    date_min = ""
    date_max = ""
    for event in events:
        if not isinstance(event, dict):
            continue
        event_type = str(event.get("type") or "Unknown")
        type_counts[event_type] = type_counts.get(event_type, 0) + 1
        created = str(event.get("created_at") or "")
        hour = _iso_hour(created)
        if hour is not None:
            hours.append(hour)
        if created:
            if not date_min or created < date_min:
                date_min = created
            if not date_max or created > date_max:
                date_max = created
        repo = event.get("repo")
        repo_name = str(repo.get("name") or "") if isinstance(repo, dict) else ""
        if repo_name:
            repos[repo_name] = repos.get(repo_name, 0) + 1
        if event_type != "PushEvent":
            continue
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        commits = payload.get("commits") if isinstance(payload.get("commits"), list) else []
        if not commits and isinstance(payload.get("head_commit"), dict):
            commits = [payload["head_commit"]]
        for commit in commits:
            if not isinstance(commit, dict):
                continue
            commits_total += 1
            author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
            raw_email = str(author.get("email") or "").strip()
            email = ""
            if raw_email:
                try:
                    email = util.normalize_email(raw_email)
                except ValueError:
                    email = ""
            name = util.strip_ansi(str(author.get("name") or "")).strip()
            if email:
                entry = emails.setdefault(email, {
                    "count": 0,
                    "names": [],
                    "noreply": email.endswith(_NOREPLY_SUFFIX),
                    "automation": email in _AUTOMATION_EMAILS,
                })
                entry["count"] += 1
                if name and name not in entry["names"]:
                    entry["names"].append(name)
                if email.endswith(_NOREPLY_SUFFIX):
                    entry["noreply"] = True
            if email in _AUTOMATION_EMAILS:
                continue
            lowered_name = name.lower()
            if not name or lowered_name in _BOT_NAMES or lowered_name.startswith("github-actions"):
                continue
            names[name] = names.get(name, 0) + 1
    hours.sort()
    return {
        "emails": emails,
        "names": names,
        "repos": repos,
        "type_counts": type_counts,
        "hours": hours,
        "commits": commits_total,
        "date_min": date_min,
        "date_max": date_max,
    }


def quiet_window(
    hours: list[int], window: int = 6, minimum: int = _MIN_CHRONINT_EVENTS
) -> dict[str, Any]:
    """Heuristic: find the quietest circular window of UTC hours in an event sample."""
    counts = [0] * 24
    for hour in hours:
        if isinstance(hour, int) and 0 <= hour <= 23:
            counts[hour] += 1
    total = sum(counts)
    result: dict[str, Any] = {
        "total": total,
        "counts": counts,
        "sufficient": False,
        "window": window,
        "uniform": False,
        "quiet_start": None,
        "quiet_count": None,
        "tied_starts": [],
        "histogram": "",
    }
    if total < minimum:
        return result
    sums = [sum(counts[(start + offset) % 24] for offset in range(window)) for start in range(24)]
    minimum_sum = min(sums)
    tied = [start for start, value in enumerate(sums) if value == minimum_sum]
    result["sufficient"] = True
    result["tied_starts"] = tied
    if minimum_sum == max(sums):
        result["uniform"] = True
    else:
        result["quiet_start"] = tied[0]
        result["quiet_count"] = minimum_sum
    blocks = "▁▂▃▄▅▆▇█"
    peak = max(counts) or 1
    result["histogram"] = "".join(blocks[min(7, int((count / peak) * 7))] for count in counts)
    return result


def quiet_window_hypotheses(result: dict[str, Any], assumed_local_start: int = 1) -> list[str]:
    """Return implied UTC offsets if the quiet UTC window were local sleep hours."""
    starts = [start for start in (result.get("tied_starts") or []) if isinstance(start, int)]
    if result.get("quiet_start") is not None and not starts:
        starts = [int(result["quiet_start"])]
    offsets: list[str] = []
    for start in starts:
        offset = assumed_local_start - start
        while offset < -12:
            offset += 24
        while offset > 14:
            offset -= 24
        label = f"UTC{'+' if offset >= 0 else '-'}{abs(offset)}"
        if label not in offsets:
            offsets.append(label)
    return offsets


def pivot_links(quoted: str) -> list[str]:
    """Return manual GitHub pivot links (none of them are queried here)."""
    return [
        f"Profile: https://github.com/{quoted}",
        f"Repositories: https://github.com/{quoted}?tab=repositories",
        f"Gists: https://gist.github.com/{quoted}",
        f"Stars: https://github.com/{quoted}?tab=stars",
        f"GitHub user search: https://github.com/search?q={quoted}&type=users",
    ]


class GitHubModule(OSINTModule):
    """GitHub REST API profile, social graph, key metadata and event analysis."""

    key = "github"
    name = "GITHUB PROFILE"
    description = (
        "GitHub REST API profile, social accounts, orgs, top repos, gists, SSH/GPG key metadata, "
        "public events, commit identities and a labelled activity heuristic"
    )
    category = "identity"
    target_label = "GITHUB USERNAME"
    order = 50
    option_help = {
        "event_pages": "public event pages to fetch, 1-3 (100 events each; default 3; GitHub exposes at most 300)",
        "top_repos": "number of repositories to rank/list/record by stars, 1-30 (default 10)",
        "rate_limit": "probe /rate_limit for remaining core quota (true/false; default true)",
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Enrich a GitHub username through the official REST API."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        try:
            username = util.normalize_username("" if target is None else target)
        except ValueError as exc:
            return res.fail(str(exc))
        if not GH_USERNAME_RE.fullmatch(username):
            return res.fail(
                "invalid GitHub username: 1-39 characters of letters, digits or single hyphens; "
                "no leading or trailing hyphen"
            )
        res.target = username
        res.title = f"{self.name}: {username}"
        quoted = urllib.parse.quote(username, safe="")
        timeout = float(getattr(ctx.config, "timeout", 15.0) or 15.0)
        token = str(getattr(ctx.config, "github_token", "") or "").strip()
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        pages = _opt_int(opts.get("event_pages"), 3, 1, 3)
        top_limit = _opt_int(opts.get("top_repos"), 10, 1, 30)
        check_rate = _opt_bool(opts.get("rate_limit"), True)
        pivots = pivot_links(quoted)
        base = f"{API}/users/{quoted}"
        seen: set[tuple[str, str, str]] = set()
        rate_holder: dict[str, Any] = {}
        _add_finding(
            res, seen, "username", username, "target validation",
            confidence="high", detail="normalized target username (GitHub login syntax valid)",
        )

        try:
            profile = ctx.http.get_json(base, headers=headers, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            status = _exc_status(exc)
            if status == 404:
                res.add_section("PROFILE", [
                    f"No GitHub user exists with the login {username!r} (API returned HTTP 404).",
                ])
                res.add_section("PIVOT LINKS (NOT QUERIED)", pivots)
                return res.fail(f"GitHub user not found: {username} (HTTP 404)")
            if status in (403, 429):
                res.error(f"GitHub profile request was blocked or rate-limited (HTTP {status}).")
            else:
                res.error(f"GitHub profile lookup failed: {exc}")
            res.add_section("PROFILE", ["Profile unavailable due to the error above."])
            res.add_section("RATE LIMIT", self._rate_limit_lines(ctx, headers, timeout, check_rate, rate_holder))
            res.add_section("PIVOT LINKS (NOT QUERIED)", pivots)
            res.raw = {"username": username, "rate_limit": rate_holder}
            return res
        if not isinstance(profile, dict) or not profile.get("login"):
            res.error("GitHub profile response was not a user object")
            res.add_section("PROFILE", ["Profile unavailable: unexpected API response shape."])
            res.add_section("RATE LIMIT", self._rate_limit_lines(ctx, headers, timeout, check_rate, rate_holder))
            res.add_section("PIVOT LINKS (NOT QUERIED)", pivots)
            res.raw = {"username": username, "rate_limit": rate_holder}
            return res

        login = str(profile.get("login") or username)
        profile_url = _clean_url(profile.get("html_url")) or f"https://github.com/{quoted}"
        sections: dict[str, list[str]] = {}
        sections["PROFILE"] = self._profile_lines(profile, profile_url)
        self._profile_findings(profile, login, profile_url, res, seen)

        socials, social_note = self._fetch(
            ctx, res, f"{base}/social_accounts", headers, timeout, "social accounts"
        )
        sections["SOCIAL ACCOUNTS"] = self._social_lines(socials, social_note, res, seen)
        orgs, orgs_note = self._fetch(ctx, res, f"{base}/orgs", headers, timeout, "organizations")
        sections["ORGANIZATIONS"] = self._org_lines(orgs, orgs_note, res, seen)
        repos, repos_note = self._fetch(
            ctx, res, f"{base}/repos?per_page=100&sort=updated", headers, timeout, "repositories"
        )
        sections["TOP REPOSITORIES"] = self._repo_lines(repos, repos_note, top_limit, res, seen, quoted)
        gists, gists_note = self._fetch(ctx, res, f"{base}/gists?per_page=100", headers, timeout, "gists")
        sections["GISTS"] = self._gist_lines(gists, gists_note, res, seen, quoted)
        keys, keys_note = self._fetch(ctx, res, f"{base}/keys", headers, timeout, "SSH keys")
        sections["SSH KEYS (METADATA ONLY)"] = self._ssh_lines(keys, keys_note)
        gpg_keys, gpg_note = self._fetch(
            ctx, res, f"{base}/gpg_keys", headers, timeout, "GPG keys"
        )
        sections["GPG KEYS (METADATA ONLY)"] = self._gpg_lines(gpg_keys, gpg_note, res, seen)
        events, events_note = self._events(ctx, res, headers, timeout, base, pages)
        stats = extract_push_identities(events)
        sections["PUBLIC EVENTS"] = self._event_lines(events, events_note, stats, pages)
        sections["COMMIT AUTHOR IDENTITIES (SELF-REPORTED)"] = self._identity_lines(
            stats, login, profile, res, seen
        )
        sections["CHRONINT: ACTIVITY HEURISTIC (LOW CONFIDENCE)"] = self._chronint_lines(stats)
        rate_lines = self._rate_limit_lines(ctx, headers, timeout, check_rate, rate_holder)
        sections["RATE LIMIT"] = rate_lines
        sections["PIVOT LINKS (NOT QUERIED)"] = pivots
        for name, lines in sections.items():
            res.add_section(name, lines)
        res.raw = {
            "username": login,
            "profile_url": profile_url,
            "events": len(events),
            "commit_authors": {
                email: {"count": entry["count"], "noreply": entry["noreply"]}
                for email, entry in stats["emails"].items()
            },
            "event_types": stats["type_counts"],
            "chronint": quiet_window(stats["hours"]),
            "rate_limit": rate_holder,
        }
        return res

    # -- HTTP helpers ---------------------------------------------------------
    def _fetch(
        self,
        ctx: ModuleContext,
        res: ModuleResult,
        url: str,
        headers: dict[str, str],
        timeout: float,
        label: str,
    ) -> tuple[list[Any] | None, str]:
        """Fetch one list resource; return (data, failure note) and record errors."""
        try:
            data = ctx.http.get_json(url, headers=headers, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            status = _exc_status(exc)
            if status == 404:
                return None, "not available (HTTP 404)"
            if status in (403, 429):
                res.error(f"GitHub {label}: blocked or rate-limited (HTTP {status})")
            else:
                res.error(f"GitHub {label} lookup failed: {exc}")
            return None, f"lookup failed ({util.truncate(str(exc), 120)})"
        if not isinstance(data, list):
            res.error(f"GitHub {label} returned an unexpected response shape")
            return None, "unexpected response shape"
        return data, ""

    def _events(
        self,
        ctx: ModuleContext,
        res: ModuleResult,
        headers: dict[str, str],
        timeout: float,
        base: str,
        max_pages: int,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Fetch up to three pages of public events (100 each); return (events, notes)."""
        events: list[dict[str, Any]] = []
        notes: list[str] = []
        seen_ids: set[str] = set()
        for page in range(1, max_pages + 1):
            url = f"{base}/events/public?per_page=100&page={page}"
            try:
                data = ctx.http.get_json(url, headers=headers, timeout=timeout)
            except Exception as exc:  # noqa: BLE001 - per-source failure
                status = _exc_status(exc)
                if status == 404:
                    notes.append(f"Events page {page}: not available (HTTP 404).")
                    break
                if status in (403, 429):
                    res.error(f"GitHub public events page {page}: blocked or rate-limited (HTTP {status})")
                else:
                    res.error(f"GitHub public events page {page} lookup failed: {exc}")
                notes.append(f"Events page {page} unavailable; event analysis is incomplete.")
                break
            if not isinstance(data, list):
                res.error("GitHub public events returned an unexpected response shape")
                notes.append("Events response had an unexpected shape; event analysis is incomplete.")
                break
            added = 0
            for event in data:
                if not isinstance(event, dict):
                    continue
                event_id = str(event.get("id") or "")
                if event_id and event_id in seen_ids:
                    continue
                if event_id:
                    seen_ids.add(event_id)
                events.append(event)
                added += 1
            if len(data) < 100 or added == 0:
                break
        return events, notes

    def _rate_limit_lines(
        self,
        ctx: ModuleContext,
        headers: dict[str, str],
        timeout: float,
        enabled: bool,
        holder: dict[str, Any],
    ) -> list[str]:
        """Probe /rate_limit best effort and return section lines.

        The probe is auxiliary metadata: a probe failure is noted in the section
        but does not by itself mark the module result as partial.
        """
        if not enabled:
            return ["Skipped: disabled by option rate_limit=false."]
        try:
            data = ctx.http.get_json(f"{API}/rate_limit", headers=headers, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - auxiliary probe
            return [f"Rate-limit status unavailable: {util.truncate(str(exc), 160)}"]
        info = parse_rate_limit(data)
        holder.update(info)
        if not info:
            return ["Rate-limit response did not contain core quota fields."]
        lines: list[str] = []
        remaining = info.get("remaining")
        limit = info.get("limit")
        if remaining is not None and limit is not None:
            lines.append(f"Core API quota remaining: {remaining}/{limit}")
        elif remaining is not None:
            lines.append(f"Core API quota remaining: {remaining}")
        if info.get("reset_iso"):
            lines.append(f"Quota resets at: {info['reset_iso']} (UTC)")
        if headers.get("Authorization"):
            lines.append("Authenticated with config.github_token (higher hourly quota).")
        else:
            lines.append(
                "Unauthenticated requests: GitHub allows 60 requests/hour per IP; set config.github_token for 5,000/hour."
            )
        return lines

    # -- profile --------------------------------------------------------------
    def _profile_lines(self, profile: dict[str, Any], profile_url: str) -> list[str]:
        """Build the PROFILE section lines from a user object."""
        lines: list[str] = []
        fields = (
            ("Login", "login", 80), ("ID", "id", 40), ("Name", "name", 120),
            ("Company", "company", 120), ("Blog", "blog", 160), ("Location", "location", 120),
            ("Public email", "email", 160), ("Twitter/X username", "twitter_username", 80),
            ("Bio", "bio", 300), ("Public repos", "public_repos", 20), ("Public gists", "public_gists", 20),
            ("Followers", "followers", 20), ("Following", "following", 20),
            ("Created at", "created_at", 40), ("Updated at", "updated_at", 40),
            ("Hireable", "hireable", 20), ("Site admin", "site_admin", 20),
        )
        for label, key, limit in fields:
            value = profile.get(key)
            if value is None or value == "" or value == []:
                lines.append(f"{label}: (none)")
            else:
                lines.append(f"{label}: {util.truncate(util.strip_ansi(value), limit)}")
        lines.append(f"Profile URL: {profile_url}")
        avatar = _clean_url(profile.get("avatar_url"))
        if avatar:
            lines.append(f"Avatar URL (not fetched): {avatar}")
        return lines

    def _profile_findings(
        self,
        profile: dict[str, Any],
        login: str,
        profile_url: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
    ) -> None:
        """Add username/person/email/location/url findings from the profile."""
        _add_finding(
            res, seen, "username", login, "GitHub API: /users",
            confidence="high", detail=f"profile={profile_url}",
        )
        _add_finding(
            res, seen, "url", profile_url, "GitHub API: /users",
            confidence="high", detail=f"GitHub profile for {login}",
        )
        name = util.strip_ansi(str(profile.get("name") or "")).strip()
        if name and name.lower() != login.lower():
            _add_finding(
                res, seen, "person", util.truncate(name, 120), "GitHub profile",
                confidence="medium", detail="display name claimed on the GitHub profile",
            )
        location = util.strip_ansi(str(profile.get("location") or "")).strip()
        if location:
            _add_finding(
                res, seen, "location", util.truncate(location, 120), "GitHub profile",
                confidence="medium", detail="self-reported profile location",
            )
        raw_email = str(profile.get("email") or "").strip()
        if raw_email:
            try:
                email = util.normalize_email(raw_email)
            except ValueError:
                email = ""
            if email:
                _add_finding(
                    res, seen, "email", email, "GitHub profile",
                    confidence="medium", detail="public email listed on the GitHub profile",
                )
        twitter = str(profile.get("twitter_username") or "").strip()
        if twitter:
            try:
                handle = util.normalize_username(twitter)
            except ValueError:
                handle = ""
            if handle:
                _add_finding(
                    res, seen, "username", handle, "GitHub profile (twitter_username)",
                    confidence="medium", detail="X/Twitter handle listed on the GitHub profile",
                )
        raw_blog = str(profile.get("blog") or "").strip()
        if raw_blog:
            blog = _clean_url(raw_blog)
            if blog:
                note = "blog URL listed on the GitHub profile"
                if raw_blog.lower().startswith("http://"):
                    note += " (http URL normalized to https)"
                _add_finding(
                    res, seen, "url", blog, "GitHub profile (blog)",
                    confidence="medium", detail=note,
                )

    # -- sub-resource section builders ---------------------------------------
    def _social_lines(
        self,
        socials: list[Any] | None,
        note: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
    ) -> list[str]:
        """Build SOCIAL ACCOUNTS lines and findings."""
        if socials is None:
            return [f"Social accounts: {note}."]
        if not socials:
            return ["No public social accounts returned."]
        lines: list[str] = []
        for item in socials:
            if not isinstance(item, dict):
                continue
            provider = util.truncate(util.strip_ansi(str(item.get("provider") or "unknown")), 60)
            raw_url = str(item.get("url") or item.get("link") or "").strip()
            clean = _clean_url(raw_url)
            if clean:
                lines.append(f"{provider}: {clean}")
                _add_finding(
                    res, seen, "url", clean, "GitHub social_accounts",
                    confidence="medium", detail=f"provider={provider}",
                )
            elif raw_url:
                lines.append(f"{provider}: {util.truncate(raw_url, 160)} (not a valid HTTPS URL; not recorded)")
        return lines or ["No usable social account entries returned."]

    def _org_lines(
        self,
        orgs: list[Any] | None,
        note: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
    ) -> list[str]:
        """Build ORGANIZATIONS lines and findings."""
        if orgs is None:
            return [f"Organizations: {note}."]
        if not orgs:
            return ["No public organization memberships returned."]
        lines: list[str] = []
        for item in orgs:
            if not isinstance(item, dict):
                continue
            org_login = str(item.get("login") or "").strip()
            if not org_login:
                continue
            desc = util.strip_ansi(str(item.get("description") or "")).strip()
            org_url = _clean_url(item.get("html_url")) or (
                f"https://github.com/{urllib.parse.quote(org_login, safe='')}"
            )
            lines.append(
                f"{org_login}: {org_url}" + (f" — {util.truncate(desc, 120)}" if desc else "")
            )
            _add_finding(
                res, seen, "org", org_login, "GitHub API: /orgs",
                confidence="high",
                detail=f"public organization membership; url={org_url}"
                + (f"; {util.truncate(desc, 100)}" if desc else ""),
            )
        return lines or ["No usable organization entries returned."]

    def _repo_lines(
        self,
        repos: list[Any] | None,
        note: str,
        limit: int,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        quoted: str,
    ) -> list[str]:
        """Build TOP REPOSITORIES lines and findings."""
        if repos is None:
            return [f"Repositories: {note}."]
        if not repos:
            return ["No public repositories returned."]
        top = rank_repositories(repos, limit)
        lines = [f"Public repositories returned: {len(repos)}; top {len(top)} ranked by stars:"]
        for repo in top:
            name = str(repo.get("name") or "")
            full_name = str(repo.get("full_name") or name)
            repo_url = _clean_url(repo.get("html_url")) or (
                f"https://github.com/{quoted}/{urllib.parse.quote(name, safe='')}"
            )
            stars = repo.get("stargazers_count") if isinstance(repo.get("stargazers_count"), int) else 0
            forks = repo.get("forks_count") if isinstance(repo.get("forks_count"), int) else 0
            language = repo.get("language") or "-"
            desc = util.strip_ansi(str(repo.get("description") or "")).strip()
            lines.append(
                f"- {full_name} | stars={stars} forks={forks} language={language} | {repo_url}"
                + (f" — {util.truncate(desc, 100)}" if desc else "")
            )
            _add_finding(
                res, seen, "url", repo_url, "GitHub API: /repos",
                confidence="high",
                detail=f"repository {full_name}; stars={stars}; forks={forks}; language={language}",
            )
            homepage = _clean_url(repo.get("homepage"))
            if homepage:
                _add_finding(
                    res, seen, "url", homepage, f"GitHub repo homepage ({full_name})",
                    confidence="medium", detail="homepage URL listed on the repository",
                )
        return lines

    def _gist_lines(
        self,
        gists: list[Any] | None,
        note: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        quoted: str,
    ) -> list[str]:
        """Build GISTS lines and URL findings."""
        if gists is None:
            return [f"Gists: {note}."]
        if not gists:
            return ["No public gists returned."]
        ordered = sorted(
            (gist for gist in gists if isinstance(gist, dict)),
            key=lambda gist: str(gist.get("created_at") or ""),
            reverse=True,
        )
        lines = [f"Public gists returned: {len(ordered)} (newest first; up to 20 shown):"]
        for index, gist in enumerate(ordered[:20]):
            gist_id = str(gist.get("id") or "")
            gist_url = _clean_url(gist.get("html_url")) or (
                f"https://gist.github.com/{quoted}/{urllib.parse.quote(gist_id, safe='')}"
                if gist_id else ""
            )
            files = gist.get("files") if isinstance(gist.get("files"), dict) else {}
            file_names = ", ".join(list(files.keys())[:6]) or "-"
            desc = util.strip_ansi(str(gist.get("description") or "")).strip()
            lines.append(
                f"- {gist_id or '(no id)'} | created={gist.get('created_at') or '-'} | "
                f"files={file_names} | {gist_url or '(no URL)'}"
                + (f" — {util.truncate(desc, 100)}" if desc else "")
            )
            if gist_url and index < 10:
                _add_finding(
                    res, seen, "url", gist_url, "GitHub API: /gists",
                    confidence="medium", detail=f"public gist id={gist_id or '-'}; files={file_names}",
                )
        if len(ordered) > 20:
            lines.append(f"... {len(ordered) - 20} more gist(s) not listed.")
        return lines

    def _ssh_lines(self, keys: list[Any] | None, note: str) -> list[str]:
        """Build SSH key metadata lines (key material is never displayed)."""
        if keys is None:
            return [f"SSH keys: {note}."]
        if not keys:
            return ["No public SSH keys returned."]
        lines = [
            f"Public SSH keys returned: {len(keys)} (metadata only; key material is not displayed or recorded):"
        ]
        for item in keys:
            if not isinstance(item, dict):
                continue
            key_type, fingerprint = ssh_key_metadata(item)
            title = util.strip_ansi(str(item.get("title") or "")).strip()
            lines.append(
                f"- id={item.get('id')} title={util.truncate(title, 60) or '-'} "
                f"type={key_type or '-'} fingerprint={fingerprint or 'unavailable'} "
                f"created={item.get('created_at') or '-'}"
            )
        return lines

    def _gpg_lines(
        self,
        gpg_keys: list[Any] | None,
        note: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
    ) -> list[str]:
        """Build GPG key metadata lines and verified-email findings."""
        if gpg_keys is None:
            return [f"GPG keys: {note}."]
        if not gpg_keys:
            return ["No public GPG keys returned."]
        lines = [
            f"Public GPG keys returned: {len(gpg_keys)} (metadata only; key material is not displayed or recorded):"
        ]
        for item in gpg_keys:
            if not isinstance(item, dict):
                continue
            key_id = util.strip_ansi(str(item.get("key_id") or "")).strip()
            emails = item.get("emails") if isinstance(item.get("emails"), list) else []
            email_bits: list[str] = []
            for entry in emails:
                if not isinstance(entry, dict):
                    continue
                try:
                    normalized = util.normalize_email(entry.get("email"))
                except ValueError:
                    continue
                verified = bool(entry.get("verified"))
                email_bits.append(f"{normalized}{' (verified)' if verified else ' (unverified)'}")
                _add_finding(
                    res, seen, "email", normalized, "GitHub GPG key",
                    confidence="high" if verified else "medium",
                    detail=f"GPG key {key_id or '(unknown id)'} email; verified={str(verified).lower()}",
                )
            lines.append(
                f"- key_id={key_id or '-'} created={item.get('created_at') or '-'} "
                f"expires={item.get('expires_at') or '-'} emails={', '.join(email_bits) or '-'} "
                f"can_sign={item.get('can_sign')} can_encrypt={item.get('can_encrypt')}"
            )
        return lines

    def _event_lines(
        self,
        events: list[dict[str, Any]],
        notes: list[str],
        stats: dict[str, Any],
        pages: int,
    ) -> list[str]:
        """Build PUBLIC EVENTS lines."""
        lines: list[str] = []
        if not events:
            lines.append("No public events returned." + (f" ({'; '.join(notes)})" if notes else ""))
            return lines
        lines.append(
            f"Public events analyzed: {len(events)} (up to {pages} page(s) of 100 requested; "
            "GitHub exposes at most 300 recent events)"
        )
        lines.extend(notes)
        lines.append(
            f"Event window: {stats['date_min'] or '?'} .. {stats['date_max'] or '?'} (created_at, UTC)"
        )
        type_bits = ", ".join(
            f"{key}={value}"
            for key, value in sorted(stats["type_counts"].items(), key=lambda item: (-item[1], item[0]))
        )
        lines.append("Event types: " + (util.truncate(type_bits, 400) or "-"))
        repo_bits = ", ".join(
            f"{name} ({count})"
            for name, count in sorted(stats["repos"].items(), key=lambda item: (-item[1], item[0]))[:15]
        )
        lines.append("Active repositories: " + (util.truncate(repo_bits, 400) or "-"))
        lines.append("Recent events (newest first, up to 20):")
        ordered = sorted(
            events, key=lambda event: str(event.get("created_at") or ""), reverse=True
        )
        for event in ordered[:20]:
            repo = event.get("repo") if isinstance(event.get("repo"), dict) else {}
            lines.append(
                f"- {event.get('created_at') or '?'} | {event.get('type') or 'Unknown'} | "
                f"{repo.get('name') or '-'}"
            )
        return lines

    def _identity_lines(
        self,
        stats: dict[str, Any],
        login: str,
        profile: dict[str, Any],
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
    ) -> list[str]:
        """Build commit-author lines and findings from PushEvent payloads."""
        lines = [
            "Commit identities are self-reported git metadata; they can be spoofed or belong to another "
            "person, a bot or a shared machine. Treat them as leads, not confirmed ownership.",
            f"PushEvent commits inspected: {stats['commits']}",
        ]
        emails = stats["emails"]
        names = stats["names"]
        if not emails and not names:
            lines.append("No commit author emails or names found in PushEvent payloads.")
            return lines
        profile_name = util.strip_ansi(str(profile.get("name") or "")).strip().lower()
        for email, entry in sorted(emails.items(), key=lambda item: (-item[1]["count"], item[0])):
            tags = " [noreply]" if entry["noreply"] else (" [automation]" if entry["automation"] else "")
            author_names = ", ".join(entry["names"][:3]) or "-"
            lines.append(
                f"- EMAIL {email}{tags} | commits={entry['count']} | names={util.truncate(author_names, 120)}"
            )
            if entry["automation"]:
                continue
            confidence = "low" if entry["noreply"] else "medium"
            label = (
                "GitHub noreply address found in commit metadata"
                if entry["noreply"]
                else "commit author email from PushEvent (self-reported git metadata)"
            )
            _add_finding(
                res, seen, "email", email, "GitHub PushEvent",
                confidence=confidence, detail=f"{label}; commits={entry['count']}",
            )
        for name, count in sorted(names.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"- NAME {util.truncate(name, 120)} | commits={count}")
            if name.lower() == login.lower() or name.lower() == profile_name:
                continue
            _add_finding(
                res, seen, "person", util.truncate(name, 120), "GitHub PushEvent",
                confidence="low", detail=f"commit author name (self-reported git metadata); commits={count}",
            )
        return lines

    def _chronint_lines(self, stats: dict[str, Any]) -> list[str]:
        """Build the explicitly labelled activity-pattern heuristic section."""
        window = quiet_window(stats["hours"])
        if not stats["hours"]:
            return ["No event timestamps available; no activity pattern can be estimated."]
        if not window["sufficient"]:
            return [
                f"Insufficient events for a heuristic: {window['total']} timestamp(s) is below the "
                f"minimum of {_MIN_CHRONINT_EVENTS}.",
                "No quiet-window or timezone estimate is produced.",
            ]
        lines = [
            f"Events with usable timestamps: {window['total']}",
            f"24h UTC activity histogram (00 -> 23 UTC): {window['histogram']}",
            "Hourly event counts (UTC 00-23): " + " ".join(
                f"{hour}:{count}" for hour, count in enumerate(window["counts"])
            ),
        ]
        if window["uniform"]:
            lines.append(
                "Activity is uniform across UTC hours; no distinct quiet window (and no timezone hypothesis) is reported."
            )
        else:
            start = window["quiet_start"]
            end = (start + window["window"]) % 24
            lines.append(
                f"Quietest {window['window']}-hour UTC window: {start:02d}:00-{end:02d}:00 UTC "
                f"with {window['quiet_count']} event(s)"
            )
            if len(window["tied_starts"]) > 1:
                ties = ", ".join(
                    f"{tie:02d}:00-{(tie + window['window']) % 24:02d}:00"
                    for tie in window["tied_starts"][:6]
                )
                lines.append(
                    f"Tied quiet windows ({len(window['tied_starts'])}): {ties} — the estimate is ambiguous."
                )
            offsets = quiet_window_hypotheses(window)
            if offsets:
                lines.append(
                    "HYPOTHESIS ONLY (low confidence): if the quiet window were local sleep hours 01:00-07:00, "
                    "the implied UTC offset(s) would be: " + ", ".join(offsets)
                )
        lines.extend([
            "Caveats: created_at is event delivery time (pushes may be batched, scheduled or automated); "
            "GitHub exposes only up to 300 recent public events; the sample may not reflect sleep or work "
            "habits; daylight-saving shifts are ignored.",
            "Treat this as a weak heuristic, not a confirmed timezone or location.",
        ])
        return lines


MODULE = GitHubModule()
