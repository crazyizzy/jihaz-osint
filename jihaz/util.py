"""Shared helpers: safe identifiers, HTML escaping, validation, formatting.

Everything here is deterministic and side-effect free so it can be unit tested
without network access.
"""
from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SAFE_FRAGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
_TLD_LABEL = r"(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)"
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" + _TLD_LABEL + r"$"
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


class PathSafetyError(ValueError):
    """Raised when a path would escape its allowed base directory."""


def strip_ansi(value: Any) -> str:
    """Remove ANSI/VT escape sequences and control characters from text."""
    text = _ANSI_RE.sub("", "" if value is None else str(value))
    return _CONTROL_RE.sub("", text)


def slugify(value: Any, *, maxlen: int = 40, default: str = "target") -> str:
    """Turn arbitrary operator input into a safe single path component.

    Only ``[A-Za-z0-9._-]`` survives; leading dots/dashes are removed so the
    result can never be ``..`` or a hidden/dashed option-looking name.
    """
    text = strip_ansi(value).strip()
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    text = _SAFE_FRAGMENT_RE.sub("_", text)
    text = re.sub(r"_+", "_", text).strip("._-")
    if len(text) > maxlen:
        text = text[:maxlen].rstrip("._-")
    return text or default


def html_escape(value: Any) -> str:
    """Escape untrusted values for inclusion in HTML text or attributes."""
    return html.escape("" if value is None else str(value), quote=True)


def json_for_script(obj: Any) -> str:
    """Serialize JSON so it is safe to embed inside a ``<script>`` element."""
    text = json.dumps(obj, ensure_ascii=True, default=str)
    return (
        text.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def now_stamp() -> str:
    """Local timestamp used for human-sortable case directory names."""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def utc_iso() -> str:
    """Current UTC time as ISO-8601 (seconds precision)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def local_iso() -> str:
    """Current local time as ISO-8601 (seconds precision)."""
    return datetime.now().astimezone().replace(microsecond=0).isoformat()


def truncate(value: Any, maxlen: int = 200, *, suffix: str = "…") -> str:
    """Shorten a string to ``maxlen`` characters including the suffix."""
    text = "" if value is None else str(value)
    if maxlen <= 0:
        return ""
    if len(text) <= maxlen:
        return text
    if maxlen <= len(suffix):
        return text[:maxlen]
    return text[: maxlen - len(suffix)] + suffix


def normalize_domain(value: Any) -> str:
    """Normalise operator-supplied domains/hostnames; raise ValueError if invalid."""
    text = strip_ansi(value).strip().lower()
    if "://" in text:
        from urllib.parse import urlsplit

        text = urlsplit(text).hostname or ""
    text = text.split("/", 1)[0].split("@")[-1]
    if ":" in text and text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.strip(". ")
    if not text:
        raise ValueError("empty domain")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError as exc:  # pragma: no cover - defensive
        raise ValueError(f"invalid domain: {value!r}") from exc
    if not _DOMAIN_RE.match(text):
        raise ValueError(f"invalid domain: {value!r}")
    return text


def is_domain(value: Any) -> bool:
    try:
        normalize_domain(value)
        return True
    except ValueError:
        return False


def normalize_email(value: Any) -> str:
    """Normalise an email address; raise ValueError if it does not look valid."""
    text = strip_ansi(value).strip().lower()
    if not _EMAIL_RE.match(text) or len(text) > 320:
        raise ValueError(f"invalid email: {value!r}")
    local, _, domain = text.rpartition("@")
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        raise ValueError(f"invalid email: {value!r}")
    try:
        if normalize_domain(domain) != domain:
            raise ValueError(f"invalid email: {value!r}")
    except ValueError as exc:
        raise ValueError(f"invalid email: {value!r}") from exc
    return text


def normalize_username(value: Any) -> str:
    """Strip leading @/spaces and validate a social handle."""
    text = strip_ansi(value).strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", text):
        raise ValueError(f"invalid username: {value!r}")
    return text


def parse_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IPv4/IPv6 literal; raise ValueError if invalid."""
    text = strip_ansi(value).strip().strip("[]")
    try:
        return ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc


def is_public_ip(value: Any) -> bool:
    """True for globally routable addresses (excludes private/CGNAT/reserved)."""
    try:
        ip = parse_ip(value) if not isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else value
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return False
    if ip.is_reserved or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


def safe_join(base: str | Path, *parts: str) -> Path:
    """Join ``parts`` under ``base``, refusing absolute paths and ``..`` escapes.

    Symlinked components are resolved before the containment check.
    """
    base_path = Path(base).expanduser().resolve()
    joined = Path(base)
    for part in parts:
        if part is None or str(part) == "":
            continue
        piece = Path(str(part))
        if piece.is_absolute() or piece.name in {".", ".."} or piece.parent != Path("."):
            raise PathSafetyError(f"unsafe path component: {part!r}")
        joined = joined / piece
    resolved = joined.expanduser().resolve()
    try:
        resolved.relative_to(base_path)
    except ValueError as exc:
        raise PathSafetyError(f"path escapes base directory: {part!r}") from exc
    return resolved


def atomic_write(path: str | Path, text: str, *, encoding: str = "utf-8") -> None:
    """Write text to a file atomically (temp file + rename in same directory)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp-", suffix=target.suffix)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(text)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def validate_http_url(value: Any, *, allowed_schemes: tuple[str, ...] = ("http", "https")) -> str:
    """Validate an absolute HTTP(S) URL; raise ValueError otherwise."""
    from urllib.parse import urlsplit, urlunsplit

    text = strip_ansi(value).strip()
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise ValueError(f"invalid URL: {value!r}") from exc
    if parts.scheme.lower() not in allowed_schemes:
        raise ValueError(f"URL scheme not allowed: {parts.scheme!r}")
    if not parts.netloc:
        raise ValueError(f"URL has no host: {value!r}")
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, parts.fragment))


def human_int(value: Any) -> str:
    """Format large integers with thousands separators, leaving bad input alone."""
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)
