"""USERNAME module: native account discovery across curated public JSON APIs.

The module queries a bounded set of stable, keyless HTTPS endpoints concurrently
(the shared :class:`~jihaz.net.HttpClient` still enforces per-host rate limits)
and classifies every platform as FOUND, NOT FOUND or UNKNOWN. A FOUND result
requires a 2xx JSON payload that confirms the exact account, so generic soft-404
pages cannot create false positives. ``maigret`` is used only as an optional
extra engine when it is present on ``PATH`` and is never required.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

from .. import util
from .base import ModuleContext, ModuleResult, OSINTModule

State = Literal["found", "not_found", "unknown"]

_BOOL_TRUE = {"1", "true", "yes", "on", "y"}
_BOOL_FALSE = {"0", "false", "no", "off", "n", ""}
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_STATUS_RE = re.compile(r"\bHTTP\s+(\d{3})\b")
_MAIGRET_CLAIMED = {"claimed", "found", "exists"}


# -- small helpers ------------------------------------------------------------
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


def _epoch_to_iso(value: Any) -> str:
    """Format an epoch (seconds or milliseconds) as ISO-8601 UTC, or ''."""
    if value is None or isinstance(value, bool):
        return ""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if number > 1e11:
        number /= 1000.0
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _detail(**fields: Any) -> str:
    """Join non-empty key=value fields into a compact one-line detail."""
    parts: list[str] = []
    for key, value in fields.items():
        if value is None or value == "" or value == [] or value == {}:
            continue
        parts.append(f"{key}={util.truncate(value, 80)}")
    return "; ".join(parts)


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


def _require_dict(data: Any, source: str) -> dict[str, Any]:
    """Return ``data`` as a dict or raise ValueError for an unexpected payload."""
    if not isinstance(data, dict):
        raise ValueError(f"{source}: expected a JSON object, got {type(data).__name__}")
    return data


# -- pure response parsers (state, detail, profile_url) ------------------------
def parse_github(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``api.github.com/users/{username}`` JSON."""
    payload = _require_dict(data, "GitHub")
    login = str(payload.get("login") or "")
    if not login:
        raise ValueError("GitHub: response has no login field")
    if login.lower() != username.lower():
        return "not_found", f"API returned login {login!r}", ""
    detail = _detail(
        id=payload.get("id"),
        name=payload.get("name"),
        public_repos=payload.get("public_repos"),
        followers=payload.get("followers"),
    )
    return "found", detail, _clean_url(payload.get("html_url"))


def parse_gitlab(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``gitlab.com/api/v4/users?username=`` JSON."""
    if not isinstance(data, list):
        raise ValueError(f"GitLab: expected a JSON list, got {type(data).__name__}")
    for item in data:
        if not isinstance(item, dict):
            continue
        if str(item.get("username") or "").lower() != username.lower():
            continue
        detail = _detail(id=item.get("id"), name=item.get("name"), state=item.get("state"))
        return "found", detail, _clean_url(item.get("web_url"))
    return "not_found", "no exact username match in GitLab API results", ""


def parse_codeberg(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``codeberg.org/api/v1/users/{username}`` JSON."""
    payload = _require_dict(data, "Codeberg")
    login = str(payload.get("login") or "")
    if not login:
        if payload.get("message"):
            return "not_found", f"API message: {util.truncate(payload['message'], 80)}", ""
        raise ValueError("Codeberg: response has no login field")
    if login.lower() != username.lower():
        return "not_found", f"API returned login {login!r}", ""
    detail = _detail(id=payload.get("id"), full_name=payload.get("full_name"))
    quoted = urllib.parse.quote(login, safe="")
    return "found", detail, f"https://codeberg.org/{quoted}"


def parse_reddit(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``reddit.com/user/{username}/about.json`` JSON."""
    payload = _require_dict(data, "Reddit")
    inner = payload.get("data")
    if not isinstance(inner, dict):
        raise ValueError("Reddit: response has no data object (possible bot challenge)")
    name = str(inner.get("name") or "")
    if not name:
        raise ValueError("Reddit: response has no account name")
    if name.lower() != username.lower():
        return "not_found", f"API returned account {name!r}", ""
    detail = _detail(
        created_utc=_epoch_to_iso(inner.get("created_utc")),
        link_karma=inner.get("link_karma"),
        comment_karma=inner.get("comment_karma"),
    )
    quoted = urllib.parse.quote(name, safe="")
    return "found", detail, f"https://www.reddit.com/user/{quoted}/"


def parse_hn(data: Any, username: str) -> tuple[State, str, str]:
    """Parse a Hacker News Firebase ``/v0/user/{username}.json`` response."""
    if data is None:
        return "not_found", "no such Hacker News user (null response)", ""
    payload = _require_dict(data, "Hacker News")
    if "id" not in payload:
        raise ValueError("Hacker News: response has no id field")
    uid = str(payload.get("id") or "")
    if uid.lower() != username.lower():
        return "not_found", f"API returned user {uid!r}", ""
    detail = _detail(created=_epoch_to_iso(payload.get("created")), karma=payload.get("karma"))
    quoted = urllib.parse.quote(uid, safe="")
    return "found", detail, f"https://news.ycombinator.com/user?id={quoted}"


def parse_keybase(data: Any, username: str) -> tuple[State, str, str]:
    """Parse a Keybase ``user/lookup.json?username=`` response."""
    payload = _require_dict(data, "Keybase")
    status = payload.get("status") if isinstance(payload.get("status"), dict) else {}
    code = status.get("code")
    name = str(status.get("name") or "")
    them = payload.get("them")
    if isinstance(them, list):
        them = them[0] if them else None
    if isinstance(them, dict):
        basics = them.get("basics") if isinstance(them.get("basics"), dict) else {}
        uname = str(basics.get("username") or "")
        if uname.lower() == username.lower():
            detail = _detail(uid=them.get("id"), ctime=_epoch_to_iso(basics.get("ctime")))
            quoted = urllib.parse.quote(uname, safe="")
            return "found", detail, f"https://keybase.io/{quoted}"
        return "not_found", "no matching Keybase user returned", ""
    if code == 205 or name == "NOT_FOUND":
        return "not_found", "Keybase reported NOT_FOUND", ""
    if code == 100 or name == "INPUT_ERROR":
        return "unknown", "Keybase rejected the name (INPUT_ERROR); it may be invalid or unregistered there", ""
    if code == 0 and them in (None, []):
        return "not_found", "Keybase returned an empty result", ""
    raise ValueError(f"Keybase: unexpected status {code!r}/{name!r}")


def parse_npm(data: Any, username: str) -> tuple[State, str, str]:
    """Parse npm registry maintainer-search JSON (profile pages are bot-protected)."""
    payload = _require_dict(data, "npm")
    objects = payload.get("objects")
    if not isinstance(objects, list):
        raise ValueError("npm: registry search response has no objects list")
    packages: list[str] = []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        pkg = obj.get("package") if isinstance(obj.get("package"), dict) else {}
        maintainers = pkg.get("maintainers") if isinstance(pkg.get("maintainers"), list) else []
        matched = False
        for maintainer in maintainers:
            if not isinstance(maintainer, dict):
                continue
            handle = str(maintainer.get("username") or maintainer.get("name") or "")
            if handle.lower() == username.lower():
                matched = True
                break
        if matched and pkg.get("name"):
            packages.append(str(pkg["name"]))
    if packages:
        listed = ", ".join(packages[:3]) + (" ..." if len(packages) > 3 else "")
        detail = f"maintainer of {len(packages)} package(s) in search results: {listed}"
        quoted = urllib.parse.quote(username, safe="")
        return "found", detail, f"https://www.npmjs.com/~{quoted}"
    return "unknown", (
        "npm registry maintainer search returned no package for this username; "
        "the account may exist without public packages (profile pages are bot-protected)"
    ), ""


def parse_dockerhub(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``hub.docker.com/v2/users/{username}/`` JSON."""
    payload = _require_dict(data, "Docker Hub")
    name = str(payload.get("username") or "")
    if not name:
        raise ValueError("Docker Hub: response has no username field")
    if name.lower() != username.lower():
        return "not_found", f"API returned user {name!r}", ""
    detail = _detail(
        id=payload.get("id"),
        full_name=payload.get("full_name"),
        location=payload.get("location"),
        date_joined=payload.get("date_joined"),
    )
    quoted = urllib.parse.quote(name, safe="")
    return "found", detail, f"https://hub.docker.com/u/{quoted}"


def parse_lichess(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``lichess.org/api/user/{username}`` JSON."""
    payload = _require_dict(data, "Lichess")
    if payload.get("error"):
        return "not_found", f"API error: {util.truncate(payload['error'], 80)}", ""
    name = str(payload.get("username") or "")
    if not name:
        raise ValueError("Lichess: response has no username field")
    if name.lower() != username.lower():
        return "not_found", f"API returned user {name!r}", ""
    detail = _detail(
        id=payload.get("id"),
        title=payload.get("title"),
        createdAt=_epoch_to_iso(payload.get("createdAt")),
        patron=payload.get("patron"),
    )
    quoted = urllib.parse.quote(name, safe="")
    return "found", detail, f"https://lichess.org/@{quoted}"


def parse_chesscom(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``api.chess.com/pub/player/{username}`` JSON."""
    payload = _require_dict(data, "Chess.com")
    name = str(payload.get("username") or "")
    if not name:
        message = str(payload.get("message") or "")
        if "not found" in message.lower():
            return "not_found", f"API message: {util.truncate(message, 80)}", ""
        raise ValueError("Chess.com: response has no username field")
    if name.lower() != username.lower():
        return "not_found", f"API returned user {name!r}", ""
    detail = _detail(
        player_id=payload.get("player_id"),
        title=payload.get("title"),
        country=payload.get("country"),
        followers=payload.get("followers"),
    )
    quoted = urllib.parse.quote(name, safe="")
    return "found", detail, f"https://www.chess.com/member/{quoted}"


def parse_mastodon(data: Any, username: str) -> tuple[State, str, str]:
    """Parse a Mastodon ``api/v1/accounts/lookup?acct=`` response."""
    payload = _require_dict(data, "Mastodon")
    if payload.get("error"):
        return "not_found", f"API error: {util.truncate(payload['error'], 80)}", ""
    name = str(payload.get("username") or "")
    if not name:
        raise ValueError("Mastodon: response has no username field")
    acct = str(payload.get("acct") or name)
    if name.lower() != username.lower():
        return "not_found", f"API returned account {acct!r}", ""
    detail = _detail(
        id=payload.get("id"),
        acct=acct,
        display_name=payload.get("display_name"),
        created_at=payload.get("created_at"),
        bot=payload.get("bot"),
    )
    profile = _clean_url(payload.get("url"))
    if not profile:
        profile = f"https://mastodon.social/@{urllib.parse.quote(name, safe='')}"
    return "found", detail, profile


def parse_stackexchange(data: Any, username: str) -> tuple[State, str, str]:
    """Parse Stack Exchange ``users?inname=`` JSON (exact display-name match)."""
    payload = _require_dict(data, "Stack Exchange")
    if payload.get("error_id") or payload.get("error_message"):
        message = payload.get("error_message") or payload.get("error_id")
        return "unknown", f"API error: {util.truncate(message, 100)}", ""
    items = payload.get("items")
    if not isinstance(items, list):
        raise ValueError("Stack Exchange: response has no items list")
    for item in items:
        if not isinstance(item, dict):
            continue
        if str(item.get("display_name") or "").lower() != username.lower():
            continue
        detail = _detail(
            user_id=item.get("user_id"),
            display_name=item.get("display_name"),
            reputation=item.get("reputation"),
        )
        return "found", detail, _clean_url(item.get("link"))
    return "not_found", "no exact Stack Overflow display-name match", ""


def parse_devto(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``dev.to/api/users/by_username?url=`` JSON."""
    payload = _require_dict(data, "dev.to")
    name = str(payload.get("username") or "")
    if not name:
        if str(payload.get("error") or "").lower() == "not found":
            return "not_found", "dev.to returned not found", ""
        raise ValueError("dev.to: response has no username field")
    if name.lower() != username.lower():
        return "not_found", f"API returned user {name!r}", ""
    detail = _detail(id=payload.get("id"), name=payload.get("name"))
    quoted = urllib.parse.quote(name, safe="")
    return "found", detail, f"https://dev.to/{quoted}"


def parse_huggingface(data: Any, username: str) -> tuple[State, str, str]:
    """Parse a Hugging Face ``api/users/{username}/overview`` response."""
    payload = _require_dict(data, "Hugging Face")
    if payload.get("error"):
        return "not_found", f"API error: {util.truncate(payload['error'], 80)}", ""
    uid = str(payload.get("_id") or payload.get("id") or "")
    if not uid:
        raise ValueError("Hugging Face: response has no user id")
    detail = _detail(
        fullname=payload.get("fullname"),
        models=payload.get("numModels"),
        datasets=payload.get("numDatasets"),
        spaces=payload.get("numSpaces"),
    )
    quoted = urllib.parse.quote(username, safe="")
    return "found", detail, f"https://huggingface.co/{quoted}"


def parse_scratch(data: Any, username: str) -> tuple[State, str, str]:
    """Parse ``api.scratch.mit.edu/users/{username}`` JSON."""
    payload = _require_dict(data, "Scratch")
    name = str(payload.get("username") or "")
    if not name:
        if payload.get("code") == "ResourceNotFound":
            return "not_found", "Scratch returned ResourceNotFound", ""
        raise ValueError("Scratch: response has no username field")
    if name.lower() != username.lower():
        return "not_found", f"API returned user {name!r}", ""
    history = payload.get("history") if isinstance(payload.get("history"), dict) else {}
    detail = _detail(
        id=payload.get("id"),
        joined=history.get("joined"),
        scratchteam=payload.get("scratchteam"),
    )
    quoted = urllib.parse.quote(name, safe="")
    return "found", detail, f"https://scratch.mit.edu/users/{quoted}/"


@dataclass(frozen=True)
class Source:
    """One curated public account-discovery endpoint."""

    name: str
    url: str                 # template; "{u}" is the percent-encoded username
    parser: Callable[[Any, str], tuple[State, str, str]]
    profile: str             # fallback public profile URL template
    confidence: str = "high"


SOURCES: tuple[Source, ...] = (
    Source("GitHub", "https://api.github.com/users/{u}", parse_github, "https://github.com/{u}"),
    Source(
        "GitLab",
        "https://gitlab.com/api/v4/users?username={u}",
        parse_gitlab,
        "https://gitlab.com/{u}",
    ),
    Source(
        "Codeberg",
        "https://codeberg.org/api/v1/users/{u}",
        parse_codeberg,
        "https://codeberg.org/{u}",
    ),
    Source(
        "Reddit",
        "https://www.reddit.com/user/{u}/about.json",
        parse_reddit,
        "https://www.reddit.com/user/{u}/",
    ),
    Source(
        "Hacker News",
        "https://hacker-news.firebaseio.com/v0/user/{u}.json",
        parse_hn,
        "https://news.ycombinator.com/user?id={u}",
    ),
    Source(
        "Keybase",
        "https://keybase.io/_/api/1.0/user/lookup.json?username={u}",
        parse_keybase,
        "https://keybase.io/{u}",
    ),
    Source(
        "npm",
        "https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=20",
        parse_npm,
        "https://www.npmjs.com/~{u}",
        confidence="medium",
    ),
    Source(
        "Docker Hub",
        "https://hub.docker.com/v2/users/{u}/",
        parse_dockerhub,
        "https://hub.docker.com/u/{u}",
    ),
    Source("Lichess", "https://lichess.org/api/user/{u}", parse_lichess, "https://lichess.org/@{u}"),
    Source(
        "Chess.com",
        "https://api.chess.com/pub/player/{u}",
        parse_chesscom,
        "https://www.chess.com/member/{u}",
    ),
    Source(
        "Mastodon (mastodon.social)",
        "https://mastodon.social/api/v1/accounts/lookup?acct={u}",
        parse_mastodon,
        "https://mastodon.social/@{u}",
    ),
    Source(
        "Stack Overflow",
        "https://api.stackexchange.com/2.3/users?inname={u}&site=stackoverflow&pagesize=20",
        parse_stackexchange,
        "",
    ),
    Source(
        "dev.to",
        "https://dev.to/api/users/by_username?url={u}",
        parse_devto,
        "https://dev.to/{u}",
    ),
    Source(
        "Hugging Face",
        "https://huggingface.co/api/users/{u}/overview",
        parse_huggingface,
        "https://huggingface.co/{u}",
    ),
    Source(
        "Scratch",
        "https://api.scratch.mit.edu/users/{u}",
        parse_scratch,
        "https://scratch.mit.edu/users/{u}/",
    ),
)


@dataclass
class Outcome:
    """Classification of one platform lookup."""

    name: str
    state: State
    detail: str = ""
    profile_url: str = ""
    error: str = ""
    confidence: str = "high"


def _lookup(
    ctx: ModuleContext,
    source: Source,
    username: str,
    quoted: str,
    timeout: float,
    token: str,
) -> Outcome:
    """Query one platform and classify the outcome; never raises."""
    url = source.url.format(u=quoted)
    headers = {"Accept": "application/json"}
    if source.name == "GitHub":
        headers["X-GitHub-Api-Version"] = "2022-11-28"
        if token:
            headers["Authorization"] = f"Bearer {token}"
    try:
        data = ctx.http.get_json(url, headers=headers, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - per-source failure
        status = _exc_status(exc)
        label = f"HTTP {status}" if status else str(exc)
        if status == 404:
            return Outcome(source.name, "not_found", "HTTP 404", confidence=source.confidence)
        if status in (401, 403, 429):
            message = f"{source.name}: blocked or rate-limited ({label})"
        else:
            message = f"{source.name}: request failed ({label})"
        return Outcome(source.name, "unknown", label, error=message, confidence=source.confidence)
    try:
        state, detail, profile = source.parser(data, username)
    except Exception as exc:  # noqa: BLE001 - malformed payload from source
        message = f"{source.name}: unreadable response ({exc})"
        return Outcome(source.name, "unknown", "unreadable response", error=message, confidence=source.confidence)
    profile_url = _clean_url(profile)
    if not profile_url and source.profile:
        profile_url = _clean_url(source.profile.format(u=quoted))
    if state == "found":
        return Outcome(source.name, "found", detail, profile_url=profile_url, confidence=source.confidence)
    return Outcome(source.name, state, detail, confidence=source.confidence)


def parse_maigret_report(data: Any) -> list[tuple[str, str]]:
    """Extract (site, profile URL) pairs from a maigret ``simple`` JSON report."""
    if isinstance(data, dict) and isinstance(data.get("sites"), dict):
        data = data["sites"]
    items: list[tuple[str, Any]] = []
    if isinstance(data, dict):
        items = list(data.items())
    elif isinstance(data, list):
        for index, item in enumerate(data):
            if isinstance(item, dict):
                label = str(item.get("sitename") or item.get("site") or index)
                items.append((label, item))
    claimed: list[tuple[str, str]] = []
    for name, item in items:
        if not isinstance(item, dict):
            continue
        status = item.get("status")
        if isinstance(status, dict):
            state = str(status.get("status") or "")
            url = str(status.get("url") or item.get("url") or "")
            site_name = str(status.get("site_name") or name)
        else:
            state = str(status or "")
            url = str(item.get("url") or "")
            site_name = name
        if state.strip().lower() in _MAIGRET_CLAIMED:
            claimed.append((site_name, url))
    return claimed


def _auto_maigret_allowed(ctx: ModuleContext) -> bool:
    """Auto-run maigret only with the real hardened HTTP client.

    Injected test doubles must stay offline and side-effect free, so the
    external binary is launched automatically only in the normal runtime path
    (or when ``use_maigret=true`` is passed explicitly).
    """
    try:
        from ..net import HttpClient
    except Exception:  # noqa: BLE001 - defensive
        return False
    return isinstance(ctx.http, HttpClient)


def _tor_proxy(ctx: ModuleContext) -> str:
    """Return a SOCKS proxy URL when the shared HTTP client is in Tor mode."""
    try:
        tor_on = bool(getattr(ctx.http, "tor_enabled", False))
    except Exception:  # noqa: BLE001 - defensive
        tor_on = False
    if not tor_on:
        return ""
    host = str(getattr(ctx.config, "tor_host", "127.0.0.1") or "127.0.0.1")
    try:
        port = int(getattr(ctx.config, "tor_port", 9050) or 9050)
    except (TypeError, ValueError):
        port = 9050
    return f"socks5://{host}:{port}"


def _run_maigret(
    username: str,
    *,
    timeout: int,
    top_sites: int,
    proxy: str = "",
) -> tuple[list[tuple[str, str]], list[str], str]:
    """Run the optional maigret binary and parse its JSON report.

    maigret only writes its report inside a temporary directory that is removed
    before returning; the module itself never writes case or database files.
    """
    binary = shutil.which("maigret")
    if not binary:
        return [], ["maigret is not installed; optional engine skipped."], ""
    notes: list[str] = []
    try:
        with tempfile.TemporaryDirectory(prefix="jihaz-maigret-") as tmp:
            opts = [
                "--json", "simple",
                "--folderoutput", tmp,
                "--timeout", "10",
                "--no-progressbar",
                "--no-color",
                "--no-recursion",
                "--no-extracting",
                "--no-autoupdate",
                "--top-sites", str(top_sites),
            ]
            if proxy:
                opts.extend(["--proxy", proxy])
                notes.append(f"maigret routed through Tor proxy {proxy}.")
            cmd = [binary, *opts, "--", username]
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=timeout, check=False, cwd=tmp
                )
            except subprocess.TimeoutExpired:
                message = f"maigret timed out after {timeout}s"
                return [], notes + [f"{message}; no maigret results were kept."], message
            except OSError as exc:
                message = f"maigret could not be started: {exc}"
                return [], notes + [message], message
            report_paths = sorted(Path(tmp).glob("report_*_simple.json"))
            if not report_paths:
                report_paths = sorted(Path(tmp).glob("report_*.json"))
            output_lines = (proc.stderr or "").strip().splitlines() or (proc.stdout or "").strip().splitlines()
            tail = util.truncate(output_lines[-1], 160) if output_lines else ""
            exit_note = f"maigret exit code {proc.returncode}" + (f": {tail}" if tail else "")
            if not report_paths:
                message = f"maigret produced no JSON report ({exit_note})"
                return [], notes + [message], message
            try:
                data = json.loads(report_paths[0].read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError) as exc:
                message = f"maigret report could not be parsed: {exc}"
                return [], notes + [message], message
            claimed = parse_maigret_report(data)
            notes.append(f"{exit_note}; JSON report parsed ({len(claimed)} claimed site(s)).")
            return claimed, notes, ""
    except OSError as exc:
        message = f"maigret temporary report directory failed: {exc}"
        return [], notes + [message], message


def pivot_links(username: str, quoted: str) -> list[str]:
    """Return manual pivot links (none of them are queried by this module)."""
    quoted_search = urllib.parse.quote(f'"{username}"', safe="")
    return [
        f"Google (quoted username): https://www.google.com/search?q={quoted_search}",
        f"DuckDuckGo (quoted username): https://html.duckduckgo.com/html/?q={quoted_search}",
        f"GitHub user search: https://github.com/search?q={quoted_search}&type=users",
        f"PyPI profile (manual; bot-protected on some networks, not auto-checked): https://pypi.org/user/{quoted}/",
        f"npm profile (manual; bot-protected on some networks): https://www.npmjs.com/~{quoted}",
    ]


class UsernameModule(OSINTModule):
    """Concurrent native account discovery with optional maigret augmentation."""

    key = "username"
    name = "USERNAME RECON"
    description = (
        "Native account discovery across curated public JSON APIs plus optional maigret engine, "
        "with FOUND/NOT FOUND/UNKNOWN classification"
    )
    category = "identity"
    target_label = "USERNAME"
    order = 10
    option_help = {
        "workers": "concurrent platform lookups, 1-8 (default 4); HTTP requests remain rate-limited per host",
        "use_maigret": (
            "optional maigret engine: omit for auto (runs only with the real HTTP client), "
            "true to force it when on PATH, false to disable"
        ),
        "maigret_timeout": "overall seconds allowed for the maigret subprocess, 10-300 (default 60)",
        "maigret_top_sites": "maigret top-sites count, 10-500 (default 100; smaller is faster)",
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Check the username against every native source and optional maigret."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        try:
            username = util.normalize_username("" if target is None else target)
        except ValueError as exc:
            return res.fail(str(exc))
        res.target = username
        res.title = f"{self.name}: {username}"
        quoted = urllib.parse.quote(username, safe="")
        timeout = float(getattr(ctx.config, "timeout", 15.0) or 15.0)
        token = str(getattr(ctx.config, "github_token", "") or "").strip()
        workers = _opt_int(opts.get("workers"), 4, 1, 8)
        outcomes = self._lookup_all(ctx, username, quoted, timeout, token, workers)

        found = [o for o in outcomes if o.state == "found"]
        not_found = [o for o in outcomes if o.state == "not_found"]
        unknown = [o for o in outcomes if o.state == "unknown"]
        seen: set[tuple[str, str, str]] = set()
        _add_finding(
            res, seen, "username", username, "target validation",
            confidence="high", detail="normalized target username",
        )
        for outcome in outcomes:
            if outcome.error:
                res.error(outcome.error)
            if outcome.state != "found":
                continue
            detail = f"profile={outcome.profile_url}" if outcome.profile_url else "profile URL not derived"
            if outcome.detail:
                detail += f"; {outcome.detail}"
            _add_finding(
                res, seen, "username", username, outcome.name,
                confidence=outcome.confidence, detail=detail,
            )

        sections: dict[str, list[str]] = {}
        sections["SUMMARY"] = [
            f"Username: {username}",
            f"Platforms checked: {len(outcomes)} (found={len(found)}, not found={len(not_found)}, unknown={len(unknown)})",
            "Found on: " + (", ".join(o.name for o in found) if found else "none"),
            "Sources are keyless public JSON endpoints; FOUND requires the payload to confirm the exact account.",
            "Generic HTTP 200 pages are never treated as hits; blocked or failing sources are reported as UNKNOWN.",
            "The same handle on different platforms may belong to different people; corroborate before attributing.",
            "Stack Overflow is matched by exact (case-insensitive) display name via its users?inname search.",
        ]
        sections["FOUND"] = [
            f"[FOUND] {o.name}: {o.profile_url or '(no profile URL derived)'}"
            + (f" — {o.detail}" if o.detail else "")
            for o in found
        ] or ["No platform returned a credible hit for this username."]
        sections["NOT FOUND"] = [
            f"[NOT FOUND] {o.name}: {o.detail or 'HTTP 404'}" for o in not_found
        ] or ["No platform returned a definitive not-found response."]
        sections["UNKNOWN"] = [
            f"[UNKNOWN] {o.name}: {o.detail}" for o in unknown
        ] or ["No platform was left unverified."]

        maigret_data: dict[str, Any] = {"ran": False}
        use_maigret_opt = opts.get("use_maigret")
        auto_mode = use_maigret_opt is None
        use_maigret = _auto_maigret_allowed(ctx) if auto_mode else _opt_bool(use_maigret_opt, True)
        maigret_binary = shutil.which("maigret")
        if not use_maigret and auto_mode:
            sections["MAIGRET (OPTIONAL ENGINE)"] = [
                "maigret is on PATH, but auto-run is skipped for an injected/non-standard HTTP client "
                "(test doubles stay offline); pass use_maigret=true to force it."
                if maigret_binary else
                "maigret was not found on PATH; optional external engine skipped."
            ]
        elif not use_maigret:
            sections["MAIGRET (OPTIONAL ENGINE)"] = ["Disabled by option use_maigret=false."]
        elif not maigret_binary:
            sections["MAIGRET (OPTIONAL ENGINE)"] = [
                "maigret was not found on PATH; optional external engine skipped."
            ]
        else:
            sites, notes, error = _run_maigret(
                username,
                timeout=_opt_int(opts.get("maigret_timeout"), 60, 10, 300),
                top_sites=_opt_int(opts.get("maigret_top_sites"), 100, 10, 500),
                proxy=_tor_proxy(ctx),
            )
            if error:
                res.error(error)
            known_urls = {o.profile_url.rstrip("/").lower() for o in found if o.profile_url}
            claimed_lines: list[str] = []
            for site, url in sites:
                clean = _clean_url(url)
                claimed_lines.append(f"[CLAIMED] {site}: {clean or url or '(no URL reported)'}")
                if clean and clean.rstrip("/").lower() in known_urls:
                    continue
                detail = f"profile={clean}" if clean else "maigret reported this site as claimed (URL unavailable)"
                _add_finding(
                    res, seen, "username", username, f"maigret:{site}",
                    confidence="medium", detail=detail,
                )
            maigret_data = {"ran": True, "claimed": len(sites)}
            sections["MAIGRET (OPTIONAL ENGINE)"] = notes + (claimed_lines or ["maigret reported no claimed sites."])

        sections["PIVOT LINKS (NOT QUERIED)"] = pivot_links(username, quoted)
        for name, lines in sections.items():
            res.add_section(name, lines)
        res.raw = {
            "username": username,
            "platforms": {
                o.name: {"state": o.state, "detail": o.detail, "profile": o.profile_url}
                for o in outcomes
            },
            "maigret": maigret_data,
        }
        return res

    def _lookup_all(
        self,
        ctx: ModuleContext,
        username: str,
        quoted: str,
        timeout: float,
        token: str,
        workers: int,
    ) -> list[Outcome]:
        """Run all platform lookups, concurrently when workers > 1, preserving order."""
        if workers <= 1:
            return [_lookup(ctx, source, username, quoted, timeout, token) for source in SOURCES]
        collected: list[Outcome | None] = [None] * len(SOURCES)
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="jihaz-user") as pool:
            futures = {
                pool.submit(_lookup, ctx, source, username, quoted, timeout, token): index
                for index, source in enumerate(SOURCES)
            }
            for future in as_completed(futures):
                index = futures[future]
                try:
                    collected[index] = future.result()
                except Exception as exc:  # noqa: BLE001 - defensive
                    collected[index] = Outcome(
                        SOURCES[index].name,
                        "unknown",
                        "internal lookup error",
                        error=f"{SOURCES[index].name}: internal error ({exc})",
                        confidence=SOURCES[index].confidence,
                    )
        return [item for item in collected if item is not None]


MODULE = UsernameModule()
