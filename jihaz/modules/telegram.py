"""TELEGRAM module: handle normalization, public t.me preview and search pivots.

Accepts ``@handle``, ``handle``, ``t.me/...``/``telegram.me/...`` URLs, and
direct image URLs (reverse-image pivots only). It fetches the keyless public
pages ``https://t.me/{handle}`` and ``https://t.me/s/{handle}`` via ``ctx.http``
(no login, no API credentials) and never asserts that an account exists when
no public preview is returned. The local image module handles local image files;
this module only builds reverse-image links when the target itself is an image URL.
"""
from __future__ import annotations

import re
import urllib.parse
from html import unescape as html_unescape
from typing import Any

from .. import util
from .base import ModuleContext, ModuleResult, OSINTModule

_BOOL_TRUE = {"1", "true", "yes", "on", "y"}
_BOOL_FALSE = {"0", "false", "no", "off", "n", ""}
_META_TAG_RE = re.compile(r"<meta\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>", re.I)
_ATTR_RE = re.compile(r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_TELEGRAM_HOSTS = frozenset({
    "t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog", "www.telegram.dog",
})
_RESERVED_PATHS = frozenset({
    "addstickers", "addemoji", "addlist", "addtheme", "proxy", "socks", "share", "iv",
    "contact", "confirmphone", "setlanguage", "bg", "invoice", "giftcode", "joinchat", "c",
})
IMAGE_EXTENSIONS = frozenset({
    ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".gif", ".webp", ".bmp", ".tif", ".tiff",
    ".avif", ".heic", ".svg",
})
_TELEGRAM_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{4,32}$")
_GENERIC_OG_TITLE = "a new era of messaging"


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


# -- pure parsing helpers -----------------------------------------------------
def validate_telegram_username(value: Any) -> str:
    """Normalize and validate a Telegram username (4-32 letters/digits/underscores)."""
    try:
        handle = util.normalize_username("" if value is None else value)
    except ValueError as exc:
        raise ValueError(f"invalid Telegram username: {value!r}") from exc
    if not _TELEGRAM_USERNAME_RE.fullmatch(handle):
        raise ValueError(
            "invalid Telegram username: use 4-32 characters of letters, digits or underscores only "
            "(dots and hyphens are not valid Telegram usernames)"
        )
    return handle


def looks_like_image_url(value: str) -> bool:
    """True when the value is an https URL whose path ends in a common image extension."""
    try:
        parts = urllib.parse.urlsplit(str(value or "").strip())
    except ValueError:
        return False
    if parts.scheme.lower() != "https" or not parts.netloc:
        return False
    path = urllib.parse.unquote(parts.path or "")
    dot = path.rfind(".")
    if dot < 0:
        return False
    return path[dot:].lower() in IMAGE_EXTENSIONS


def parse_telegram_target(value: Any) -> dict[str, str]:
    """Classify input as a Telegram handle, t.me URL or image URL.

    Returns a dict with ``kind`` (``handle`` or ``image``), ``handle``,
    ``quoted``, ``profile_url`` and ``image_url``. Raises ValueError with a
    user-facing reason for unusable input.
    """
    text = util.strip_ansi("" if value is None else value).strip()
    if not text:
        raise ValueError("a Telegram handle or t.me URL is required (e.g. @telegram or https://t.me/telegram)")
    if re.match(r"^(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)/", text, re.I) and "://" not in text:
        text = "https://" + text
    elif "://" not in text and re.match(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}/", text):
        text = "https://" + text
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", text):
        try:
            parts = urllib.parse.urlsplit(text)
        except ValueError as exc:
            raise ValueError(f"invalid URL: {value!r}") from exc
        host = (parts.hostname or "").lower()
        scheme = parts.scheme.lower()
        if host in _TELEGRAM_HOSTS:
            segments = [urllib.parse.unquote(segment) for segment in parts.path.split("/") if segment]
            if not segments:
                raise ValueError("t.me URL has no handle in its path")
            first = segments[0]
            if first.lower() == "s":
                if len(segments) < 2:
                    raise ValueError("t.me/s/ URL has no channel handle")
                candidate = segments[1]
            elif first.startswith("+") or first.lower() in {"joinchat", "c"}:
                raise ValueError(
                    "private/invite Telegram links (t.me/+, joinchat, c/) cannot be previewed without joining"
                )
            elif first.lower() in _RESERVED_PATHS:
                raise ValueError(f"t.me/{first} is a Telegram utility link, not a public username")
            else:
                candidate = first
            handle = validate_telegram_username(candidate)
            quoted = urllib.parse.quote(handle, safe="")
            return {
                "kind": "handle",
                "handle": handle,
                "quoted": quoted,
                "profile_url": f"https://t.me/{quoted}",
                "image_url": "",
            }
        if scheme != "https":
            raise ValueError("only HTTPS URLs are accepted as targets")
        try:
            clean = util.validate_http_url(text, allowed_schemes=("https",))
        except ValueError as exc:
            raise ValueError(f"invalid URL: {value!r}") from exc
        if looks_like_image_url(clean):
            return {
                "kind": "image",
                "handle": "",
                "quoted": "",
                "profile_url": "",
                "image_url": clean,
            }
        raise ValueError(
            "URL is not a t.me/telegram.me link or an image URL (image URLs need an https scheme and image extension)"
        )
    handle = validate_telegram_username(text)
    quoted = urllib.parse.quote(handle, safe="")
    return {
        "kind": "handle",
        "handle": handle,
        "quoted": quoted,
        "profile_url": f"https://t.me/{quoted}",
        "image_url": "",
    }


def _strip_html(fragment: str) -> str:
    """Remove tags/entities from an HTML fragment and collapse whitespace."""
    text = re.sub(r"<br\s*/?>", " ", str(fragment or ""), flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html_unescape(text)).strip()


def parse_meta_tags(html_text: str) -> dict[str, str]:
    """Extract <meta> name/property -> content pairs from HTML."""
    meta: dict[str, str] = {}
    for tag in _META_TAG_RE.findall(str(html_text or "")):
        attrs: dict[str, str] = {}
        for match in _ATTR_RE.finditer(tag):
            value = match.group(2) if match.group(2) is not None else match.group(3)
            attrs[match.group(1).lower()] = value or ""
        key = (attrs.get("property") or attrs.get("name") or "").strip().lower()
        if key and "content" in attrs and key not in meta:
            meta[key] = html_unescape(attrs["content"]).strip()
    return meta


def _div_text(html_text: str, class_name: str) -> str:
    """Return the stripped inner text of the first div with ``class_name``."""
    escaped = re.escape(class_name)
    pattern = re.compile(
        rf"<div\b[^>]*class=(?:\"[^\"]*\b{escaped}\b[^\"]*\"|'[^']*\b{escaped}\b[^']*')[^>]*>(.*?)</div>",
        re.I | re.S,
    )
    match = pattern.search(str(html_text or ""))
    return _strip_html(match.group(1)) if match else ""


def parse_tme_page(html_text: str) -> dict[str, Any]:
    """Parse public profile metadata from a ``t.me/{handle}`` page."""
    html = str(html_text or "")
    meta = parse_meta_tags(html)
    title_match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    title = _strip_html(title_match.group(1)) if title_match else ""
    avatar = ""
    photo = re.search(
        r"<img\b[^>]*class=(?:\"[^\"]*\btgme_page_photo_image\b[^\"]*\"|'[^']*\btgme_page_photo_image\b[^']*')[^>]*>",
        html,
        re.I,
    )
    if photo:
        for attr in _ATTR_RE.finditer(photo.group(0)):
            if attr.group(1).lower() == "src":
                avatar = html_unescape(attr.group(2) if attr.group(2) is not None else attr.group(3) or "")
                break
    if not avatar:
        avatar = meta.get("og:image", "")
    return {
        "meta": meta,
        "title": title,
        "og_title": meta.get("og:title", ""),
        "og_description": meta.get("og:description", ""),
        "og_site_name": meta.get("og:site_name", ""),
        "page_title": _div_text(html, "tgme_page_title"),
        "page_extra": _div_text(html, "tgme_page_extra"),
        "page_description": _div_text(html, "tgme_page_description"),
        "avatar": avatar,
    }


def classify_tme_page(html_text: str, handle: str, parsed: dict[str, Any]) -> tuple[str, bool]:
    """Classify a fetched t.me page as preview/no_preview/uncertain plus confirmed flag."""
    html = str(html_text or "")
    lowered = html.lower()
    handle_l = handle.lower()
    title = str(parsed.get("title") or "")
    og_title = str(parsed.get("og_title") or "")
    generic = (
        (title.lower() in {"telegram messenger", ""} and _GENERIC_OG_TITLE in og_title.lower())
        or "telegram.org/img/t_logo" in lowered
        or (_GENERIC_OG_TITLE in og_title.lower() and "tgme_page" not in lowered)
    )
    if generic:
        return "no_preview", False
    safe_handle = re.escape(handle_l)
    echo = bool(
        f"t.me/{handle_l}" in lowered
        or f"tg://resolve?domain={handle_l}" in lowered
        or f'data-post="{handle_l}/' in lowered
        or re.search(rf"telegram:\s*(?:view|contact|join)\s*@{safe_handle}\b", title, re.I)
        or re.search(rf"@{safe_handle}\b", str(parsed.get("page_extra") or ""), re.I)
    )
    preview_markup = any(
        token in lowered
        for token in ("tgme_page_title", "tgme_page_description", "tgme_page_extra", "tgme_channel_info")
    )
    if echo:
        return "preview", True
    if preview_markup or og_title or parsed.get("page_title"):
        return "preview", False
    return "uncertain", False


def parse_tme_channel_info(html_text: str) -> dict[str, Any]:
    """Parse channel title/counters/description from a ``t.me/s/{handle}`` page."""
    html = str(html_text or "")
    counters: list[dict[str, str]] = []
    blocks = re.findall(
        r"<div\b[^>]*class=\"[^\"]*\btgme_channel_info_counter\b[^\"]*\"[^>]*>(.*?)</div>",
        html,
        re.I | re.S,
    )
    for block in blocks:
        value = re.search(
            r"class=\"[^\"]*\bcounter_value\b[^\"]*\"[^>]*>(.*?)</span>", block, re.I | re.S
        )
        kind = re.search(
            r"class=\"[^\"]*\bcounter_type\b[^\"]*\"[^>]*>(.*?)</span>", block, re.I | re.S
        )
        counters.append({
            "value": _strip_html(value.group(1)) if value else "",
            "type": _strip_html(kind.group(1)) if kind else "",
        })
    return {
        "title": _div_text(html, "tgme_channel_info_header_title"),
        "username": _div_text(html, "tgme_channel_info_header_username"),
        "description": _div_text(html, "tgme_channel_info_description"),
        "counters": [item for item in counters if item["value"] or item["type"]],
        "meta": parse_meta_tags(html),
    }


def parse_tme_posts(html_text: str, handle: str) -> list[dict[str, str]]:
    """Extract recent post URLs and timestamps from a ``t.me/s/{handle}`` page."""
    html = str(html_text or "")
    prefix = handle.lower() + "/"
    posts: list[dict[str, str]] = []
    seen: set[str] = set()
    for part in html.split('data-post="')[1:]:
        match = re.match(r"([^\"]+)\"", part)
        if not match:
            continue
        post_id = html_unescape(match.group(1)).strip()
        if not post_id.lower().startswith(prefix) or post_id in seen:
            continue
        seen.add(post_id)
        time_match = re.search(r"<time[^>]*datetime=\"([^\"]+)\"", part, re.I)
        posts.append({
            "post": post_id,
            "url": "https://t.me/" + post_id,
            "datetime": html_unescape(time_match.group(1)) if time_match else "",
        })
    return posts


def build_telegram_pivots(handle: str, quoted: str | None = None) -> list[tuple[str, str]]:
    """Build URL-encoded Telegram search/profile pivot links (none are queried here)."""
    encoded = quoted or urllib.parse.quote(handle, safe="")
    quoted_handle = urllib.parse.quote(f'"{handle}"', safe="")
    quoted_at = urllib.parse.quote(f'"@{handle}"', safe="")
    site_query = urllib.parse.quote(f'site:t.me "{handle}"', safe="")
    tgstat_query = urllib.parse.quote(handle, safe="")
    return [
        ("Telegram profile", f"https://t.me/{encoded}"),
        ("Telegram web preview", f"https://t.me/s/{encoded}"),
        ("tgstat search", f"https://tgstat.com/search?q={tgstat_query}"),
        ("Google (quoted handle)", f"https://www.google.com/search?q={quoted_handle}"),
        ("Google (quoted @handle)", f"https://www.google.com/search?q={quoted_at}"),
        ("Google (site:t.me + handle)", f"https://www.google.com/search?q={site_query}"),
        ("DuckDuckGo (quoted handle)", f"https://html.duckduckgo.com/html/?q={quoted_handle}"),
    ]


def build_reverse_image_pivots(image_url: str) -> list[tuple[str, str]]:
    """Build correctly encoded reverse-image search links for an https image URL."""
    encoded = urllib.parse.quote(image_url, safe="")
    return [
        ("Google Lens", f"https://lens.google.com/uploadbyurl?url={encoded}"),
        ("Yandex Images", f"https://yandex.com/images/search?rpt=imageview&url={encoded}"),
        ("TinEye", f"https://tineye.com/search?url={encoded}"),
    ]


class TelegramModule(OSINTModule):
    """Telegram handle validation, public preview metadata and manual pivots."""

    key = "telegram"
    name = "TELEGRAM PUBLIC PREVIEW"
    description = (
        "Normalize @handle or t.me URLs, parse public t.me/s preview metadata without login, "
        "and build encoded Telegram search pivots (plus reverse-image links for image URLs)"
    )
    category = "identity"
    target_label = "TELEGRAM HANDLE / URL"
    order = 60
    option_help = {
        "preview": "fetch the public https://t.me/{handle} preview page (true/false; default true)",
        "channel_info": (
            "also fetch https://t.me/s/{handle} for channel info and recent post links when a preview "
            "was found (true/false; default true)"
        ),
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Analyse a Telegram handle/URL, or build image pivots for an image URL."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        target_text = util.strip_ansi("" if target is None else target).strip()
        try:
            parsed = parse_telegram_target(target_text)
        except ValueError as exc:
            return res.fail(str(exc))
        res.target = target_text
        res.title = f"{self.name}: {target_text}"
        seen: set[tuple[str, str, str]] = set()
        if parsed["kind"] == "image":
            return self._image_target(res, parsed, seen)
        return self._handle_target(ctx, res, parsed, opts, seen)

    # -- image URL target -----------------------------------------------------
    def _image_target(
        self,
        res: ModuleResult,
        parsed: dict[str, str],
        seen: set[tuple[str, str, str]],
    ) -> ModuleResult:
        """Return reverse-image pivots when the target is an https image URL."""
        image_url = parsed["image_url"]
        _add_finding(
            res, seen, "url", image_url, "target validation",
            confidence="high", detail="https image URL supplied as reverse-image pivot target",
        )
        pivots = build_reverse_image_pivots(image_url)
        res.add_section("TARGET", [
            f"Image URL: {image_url}",
            "Target type: image URL (not a Telegram handle); no Telegram preview was attempted.",
        ])
        res.add_section(
            "REVERSE IMAGE PIVOTS (NOT QUERIED)",
            [f"{label}: {link}" for label, link in pivots]
            + ["These links open third-party services that fetch the image URL themselves; this module does not contact them."],
        )
        res.add_section("NOTES", [
            "Only reverse-image pivot links are provided for an image URL target.",
            "For local image files use the filemeta/image modules; for Telegram account previews pass an @handle or t.me URL.",
        ])
        res.raw = {
            "target": image_url,
            "kind": "image",
            "image_url": image_url,
            "pivots": {label: link for label, link in pivots},
        }
        return res

    # -- handle target --------------------------------------------------------
    def _handle_target(
        self,
        ctx: ModuleContext,
        res: ModuleResult,
        parsed: dict[str, str],
        opts: dict[str, Any],
        seen: set[tuple[str, str, str]],
    ) -> ModuleResult:
        """Validate a handle, fetch public previews and build search pivots."""
        handle = parsed["handle"]
        quoted = parsed["quoted"]
        profile_url = parsed["profile_url"]
        preview_url = f"https://t.me/{quoted}"
        channel_url = f"https://t.me/s/{quoted}"
        timeout = float(getattr(ctx.config, "timeout", 15.0) or 15.0)
        do_preview = _opt_bool(opts.get("preview"), True)
        do_channel = _opt_bool(opts.get("channel_info"), True)
        _add_finding(
            res, seen, "username", handle, "target validation",
            confidence="high",
            detail="Telegram username (format-validated: 4-32 letters/digits/underscores; existence only from preview)",
        )
        headers = {"Accept": "text/html,application/xhtml+xml"}
        sections: dict[str, list[str]] = {}
        sections["TARGET"] = [
            f"Handle: @{handle}",
            f"Profile URL: {profile_url}",
            f"Channel preview URL: {channel_url}",
            "No login, API credentials or join is used; only public preview pages are fetched.",
        ]

        page_html = ""
        preview_info: dict[str, Any] = {}
        preview_status = "disabled"
        preview_confirmed = False
        if do_preview:
            try:
                page_html = ctx.http.get(preview_url, headers=headers, timeout=timeout)
            except Exception as exc:  # noqa: BLE001 - per-source failure
                res.error(f"Telegram public preview fetch failed: {exc}")
                preview_status = "fetch_failed"
            else:
                preview_info = parse_tme_page(page_html)
                preview_status, preview_confirmed = classify_tme_page(page_html, handle, preview_info)

        preview_lines: list[str] = []
        if not do_preview:
            preview_lines = ["Preview fetch skipped (preview=false)."]
        elif preview_status == "fetch_failed":
            preview_lines = ["Preview fetch failed — see the errors list."]
        else:
            preview_lines.append(
                f"Fetched {preview_url} ({len(page_html)} chars). Classification: {preview_status}"
                + (" (handle echoed on page)." if preview_confirmed else ".")
            )
            if preview_status == "no_preview":
                preview_lines.append(
                    "The response did not contain a public preview for this handle (Telegram may have redirected "
                    "to its generic site). The handle may not exist, may be reserved, or preview may be unavailable."
                )
            elif preview_status == "uncertain":
                preview_lines.append(
                    "The page was fetched but no recognizable Telegram profile metadata was found; "
                    "handle presence is unconfirmed."
                )
            elif not preview_confirmed:
                preview_lines.append(
                    "Metadata was found but the page did not explicitly echo this handle; treat it as unverified."
                )
            title = str(preview_info.get("title") or "")
            if title:
                preview_lines.append(f"Page title: {util.truncate(title, 160)}")
            for key, label in (
                ("og_title", "og:title"), ("og_description", "og:description"),
                ("og_site_name", "og:site_name"), ("page_title", "Profile name"),
                ("page_extra", "Profile extra"), ("page_description", "Profile description"),
                ("avatar", "Avatar/image URL (not fetched)"),
            ):
                value = util.strip_ansi(str(preview_info.get(key) or "")).strip()
                if value:
                    preview_lines.append(f"{label}: {util.truncate(value, 300)}")
        if preview_status == "preview":
            title = str(preview_info.get("page_title") or preview_info.get("og_title") or "")
            _add_finding(
                res, seen, "username", handle, "Telegram public preview",
                confidence="high" if preview_confirmed else "medium",
                detail=f"public preview {preview_url}"
                + (f"; title={util.truncate(title, 80)}" if title else ""),
            )
            _add_finding(
                res, seen, "url", profile_url, "Telegram public preview",
                confidence="high" if preview_confirmed else "medium",
                detail=f"public preview page for @{handle} (handle echoed={str(preview_confirmed).lower()})",
            )
        else:
            _add_finding(
                res, seen, "url", profile_url, "Telegram URL pattern",
                confidence="low",
                detail=f"candidate Telegram profile URL for @{handle}; existence not confirmed",
            )
        sections["PUBLIC PREVIEW (t.me)"] = preview_lines

        avatar_url = ""
        avatar_pivots: list[tuple[str, str]] = []
        if preview_status == "preview":
            raw_avatar = util.strip_ansi(str(preview_info.get("avatar") or "")).strip()
            try:
                candidate = (
                    "" if any(ch.isspace() for ch in raw_avatar)
                    else util.validate_http_url(raw_avatar, allowed_schemes=("https",))
                )
            except ValueError:
                candidate = ""
            if candidate:
                avatar_url = candidate
                avatar_pivots = build_reverse_image_pivots(avatar_url)
                _add_finding(
                    res, seen, "url", avatar_url, "Telegram public preview",
                    confidence="medium", detail="public profile/channel image URL (not fetched)",
                )
                sections["PROFILE IMAGE PIVOTS (NOT QUERIED)"] = [
                    f"Image URL: {avatar_url}",
                ] + [f"{label}: {link}" for label, link in avatar_pivots] + [
                    "These links open third-party reverse-image services that fetch the image themselves; "
                    "this module does not contact them.",
                ]

        channel_info: dict[str, Any] = {}
        posts: list[dict[str, str]] = []
        channel_lines: list[str] = []
        channel_ok = False
        if not do_channel:
            channel_lines = ["Channel preview skipped (channel_info=false)."]
        elif preview_status != "preview":
            channel_lines = ["Not attempted: no credible public profile preview was found for this handle."]
        else:
            try:
                channel_html = ctx.http.get(channel_url, headers=headers, timeout=timeout)
            except Exception as exc:  # supplementary endpoint of the same public-preview source
                channel_lines = [f"Channel preview unavailable: {util.truncate(str(exc), 160)}"]
            else:
                channel_info = parse_tme_channel_info(channel_html)
                posts = parse_tme_posts(channel_html, handle)
                meta = channel_info.get("meta") or {}
                if not (channel_info.get("title") or channel_info.get("counters") or posts or meta.get("og:title")):
                    channel_lines = [
                        "The /s/ preview page contained no recognizable channel metadata (this may be a user "
                        "account or group, a private channel, or no public preview is available)."
                    ]
                else:
                    channel_ok = True
                    if channel_info.get("title"):
                        channel_lines.append(f"Channel title: {util.truncate(channel_info['title'], 160)}")
                    if channel_info.get("username"):
                        channel_lines.append(f"Channel username: {util.truncate(channel_info['username'], 80)}")
                    counters = channel_info.get("counters") or []
                    if counters:
                        channel_lines.append(
                            "Counters: " + ", ".join(
                                f"{item['value']} {item['type']}".strip() for item in counters
                            )
                        )
                    if channel_info.get("description"):
                        channel_lines.append(
                            f"Channel description: {util.truncate(channel_info['description'], 400)}"
                        )
                    if posts:
                        channel_lines.append(f"Recent posts on preview page ({len(posts)}):")
                        for post in posts[:20]:
                            when = f" | {post['datetime']}" if post.get("datetime") else ""
                            channel_lines.append(f"- {post['url']}{when}")
                    else:
                        channel_lines.append("No recent post blocks were found in the public preview page.")
                    _add_finding(
                        res, seen, "url", channel_url, "Telegram channel preview",
                        confidence="medium",
                        detail=f"public channel preview for @{handle}"
                        + (f"; title={util.truncate(channel_info['title'], 80)}" if channel_info.get("title") else ""),
                    )
        sections["CHANNEL PREVIEW (/s/)"] = channel_lines

        pivots = build_telegram_pivots(handle, quoted)
        sections["PIVOT LINKS (NOT QUERIED)"] = [
            f"{label}: {link}" for label, link in pivots
        ] + ["These are manual search/profile links; this module did not contact them."]
        sections["NOTES"] = [
            "A t.me page without public metadata does not prove the handle is unregistered: private accounts, "
            "channels without a preview, banned handles and server-side blocks all look different.",
            "Preview metadata is supplied by Telegram's public web pages and can be changed by the account owner.",
            "Search-engine and tgstat results are not collected here; open the pivot links manually.",
        ]
        if not do_preview:
            sections["NOTES"].insert(0, "Preview fetching was disabled, so existence was not checked.")
        if not do_channel:
            channel_summary = "Channel preview: skipped (channel_info=false)"
        elif channel_ok:
            channel_summary = (
                f"Channel preview: {len(posts)} recent post(s) parsed"
                + (f"; title={util.truncate(channel_info['title'], 80)}" if channel_info.get("title") else "")
            )
        else:
            channel_summary = "Channel preview: not available"
        summary = [
            f"Handle: @{handle}",
            f"Profile URL: {profile_url}",
            f"Public preview: {preview_status}"
            + (f" (title: {util.truncate(str(preview_info.get('page_title') or preview_info.get('og_title') or ''), 100)})"
               if preview_status == "preview" else ""),
            channel_summary,
        ]
        sections = {"SUMMARY": summary, **sections}
        for name, lines in sections.items():
            res.add_section(name, lines)
        res.raw = {
            "target": parsed.get("handle", handle),
            "kind": "handle",
            "handle": handle,
            "profile_url": profile_url,
            "preview_status": preview_status,
            "preview_confirmed": preview_confirmed,
            "preview": {
                key: value for key, value in preview_info.items() if key != "meta"
            },
            "channel": {
                key: value for key, value in channel_info.items() if key != "meta"
            },
            "posts": posts[:20],
            "avatar_url": avatar_url,
            "avatar_pivots": {label: link for label, link in avatar_pivots},
            "pivots": {label: link for label, link in pivots},
        }
        return res


MODULE = TelegramModule()
