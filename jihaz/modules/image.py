"""Reverse-image-search pivots for a public image URL (no download, no upload).

Validates an http(s) image URL, extracts host/filename details and builds
correctly URL-encoded pivot links for Google Lens, Yandex, TinEye, Bing visual
search and SauceNAO. The image bytes are never fetched by this module.
"""
from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from .base import ModuleContext, ModuleResult, OSINTModule
from ..util import strip_ansi, truncate, validate_http_url

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_IMAGE_EXTENSIONS = frozenset({
    ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".gif", ".webp", ".bmp",
    ".tif", ".tiff", ".avif", ".heic", ".svg", ".ico",
})


def validate_image_url(value: str) -> tuple[str, str, bool]:
    """Validate an image URL; return (clean URL, host, is_ip).

    Raises ValueError with a user-facing reason when the URL is unusable.
    """
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("URL contains whitespace or control characters; percent-encode it first")
    clean = validate_http_url(value)
    parts = urlsplit(clean)
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs with embedded credentials are not supported (remove user:pass@)")
    try:
        _port = parts.port  # raises ValueError for a non-numeric/out-of-range port
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    host = (parts.hostname or "").strip().lower()
    if not host:
        raise ValueError("URL has no host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return clean, str(ip), True
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"URL host is not a valid hostname: {host!r}") from exc
    if not _HOST_RE.match(ascii_host):
        raise ValueError(f"URL host is not a valid DNS name: {host!r}")
    return clean, ascii_host, False


def build_pivots(image_url: str) -> list[tuple[str, str]]:
    """Return (service, pivot URL) pairs for reverse-image searching ``image_url``."""
    encoded = quote(image_url)
    encoded_strict = quote(image_url, safe="")
    # Bing's "form" is a tracking token (SBIIDP / SBIVSP both seen in the wild);
    # iss=sbi + sbisrc=UrlPaste + q=imgurl:<url> carry the actual lookup.
    return [
        ("Google Lens", f"https://lens.google.com/uploadbyurl?url={encoded}"),
        ("Yandex Images", f"https://yandex.com/images/search?rpt=imageview&url={encoded}"),
        ("TinEye", f"https://tineye.com/search?url={encoded}"),
        (
            "Bing Visual Search",
            "https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIIDP"
            f"&sbisrc=UrlPaste&q=imgurl:{encoded_strict}",
        ),
        ("SauceNAO", f"https://saucenao.com/search.php?url={encoded}"),
    ]


class ImageModule(OSINTModule):
    """Build reverse-image pivots for a validated image URL without fetching it."""

    key = "image"
    name = "REVERSE IMAGE PIVOT"
    description = "Validate an image URL and build URL-encoded reverse-image search pivots (no download)."
    category = "specialized"
    target_label = "IMAGE URL"
    option_help: dict[str, str] = {}
    order = 40

    def run(self, ctx: ModuleContext, target: str, options: dict[str, Any] | None = None) -> ModuleResult:
        raw = strip_ansi(target if target is not None else "").strip()
        res = self.result(raw)
        if not raw:
            return res.fail("an image URL is required (http:// or https://)")
        try:
            clean, host, is_ip = validate_image_url(raw)
        except ValueError as exc:
            return res.fail(f"invalid image URL: {exc}")

        parts = urlsplit(clean)
        path_text = unquote(parts.path or "")
        base = strip_ansi(posixpath.basename(path_text.rstrip("/")))
        extension = posixpath.splitext(base)[1].lower() if base else ""
        filename = truncate(base, 120) if base else ""
        known_extension = extension in _IMAGE_EXTENSIONS

        image_lines = [
            f"URL: {clean}",
            f"Scheme: {parts.scheme.lower()}",
            f"Domain: {host}",
            f"Filename (from URL path): {filename or '(none)'}",
            f"Extension (from URL path): {extension or '(none)'}",
            "Image content: NOT fetched, downloaded, or uploaded by this module (no bytes inspected).",
        ]
        if not known_extension:
            image_lines.append(
                "Note: the URL path has no common image extension; the URL may still serve an image via a CDN/"
                "endpoint, or may not be an image. Extension checks here are heuristic only."
            )
        res.add_section("IMAGE URL", image_lines)
        res.add_finding(
            "url", clean, "image URL (validated input)", confidence="high",
            detail="reverse-image target URL (not fetched by this module)",
        )
        res.add_finding(
            "ip" if is_ip else "domain", host, "image URL (validated input)", confidence="high",
            detail="host extracted from the image URL",
        )

        pivots = build_pivots(clean)
        res.add_section("REVERSE IMAGE PIVOTS", [f"{name}: {link}" for name, link in pivots])
        for name, link in pivots:
            res.add_finding(
                "pivot", link, "reverse-image pivot", confidence="high",
                detail=f"{name} URL-encoded reverse-image lookup",
            )
        res.add_section("NEXT STEPS", [
            "The pivot links above open third-party services that fetch the image URL themselves; this "
            "module does not contact them.",
            "These are pivot links only: they are not automated searches and results are not collected here.",
            "To hash and inspect an image copy: download it locally, then run the filemeta module on the local path.",
            "Example (after downloading): python -m jihaz run filemeta /path/to/downloaded-image",
            "If the URL is not publicly reachable, download the image and upload it manually to the services above.",
        ])
        res.raw.update({
            "url": clean,
            "host": host,
            "filename": filename,
            "extension": extension,
            "pivots": {name: link for name, link in pivots},
        })
        return res


MODULE = ImageModule()
