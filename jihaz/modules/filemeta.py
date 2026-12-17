"""Local file inspection: hashes, magic-byte type detection, EXIF and optional VirusTotal.

Read-only: the target file is never modified, uploaded, or copied. Optional
``exiftool`` is invoked with a fixed argument list (no shell). VirusTotal is
queried by SHA-256 only (hash lookup, never file upload).
"""
from __future__ import annotations

import hashlib
import json
import math
import mimetypes
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .base import ModuleContext, ModuleResult, OSINTModule
from ..util import strip_ansi, truncate

EXIFTOOL_TIMEOUT_S = 30
HEAD_BYTES = 4096
HASH_CHUNK_BYTES = 1024 * 1024
DEFAULT_METADATA_LIMIT = 60
_VT_URL = "https://www.virustotal.com/api/v3/files/{sha256}"

# Extension -> acceptable magic-byte families (used only to flag mismatches).
_EXT_FAMILIES: dict[str, set[str]] = {
    ".png": {"png"},
    ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".jpe": {"jpeg"},
    ".gif": {"gif"},
    ".bmp": {"bmp"},
    ".tif": {"tiff"}, ".tiff": {"tiff"},
    ".webp": {"webp"},
    ".pdf": {"pdf"},
    ".zip": {"zip"}, ".docx": {"zip"}, ".xlsx": {"zip"}, ".pptx": {"zip"},
    ".odt": {"zip"}, ".ods": {"zip"}, ".odp": {"zip"}, ".epub": {"zip"},
    ".apk": {"zip"}, ".jar": {"zip"},
    ".doc": {"ole"}, ".xls": {"ole"}, ".ppt": {"ole"}, ".msi": {"ole"}, ".msg": {"ole"},
    ".exe": {"pe"}, ".dll": {"pe"}, ".sys": {"pe"}, ".scr": {"pe"},
    ".elf": {"elf"}, ".so": {"elf"},
    ".mp4": {"isobmff"}, ".m4a": {"isobmff"}, ".m4v": {"isobmff"}, ".mov": {"isobmff"},
    ".3gp": {"isobmff"},
    ".mkv": {"matroska"}, ".webm": {"matroska"},
    ".rar": {"rar"}, ".7z": {"7z"},
    ".gz": {"gzip"}, ".tgz": {"gzip"}, ".bz2": {"bzip2"}, ".xz": {"xz"}, ".zst": {"zstd"},
    ".tar": {"tar"},
    ".wav": {"wav"}, ".avi": {"avi"}, ".ogg": {"ogg"}, ".oga": {"ogg"}, ".ogv": {"ogg"},
    ".opus": {"ogg"}, ".flac": {"flac"}, ".mp3": {"mp3"},
    ".sqlite": {"sqlite"}, ".db": {"sqlite"},
    ".html": {"html", "xml"}, ".htm": {"html", "xml"},
    ".xml": {"xml"}, ".svg": {"xml"},
    ".txt": {"text"}, ".json": {"text"}, ".csv": {"text"}, ".md": {"text"},
    ".js": {"text"}, ".css": {"text"}, ".py": {"text"},
    ".sh": {"text"}, ".log": {"text"},
}


# -- hashing ------------------------------------------------------------------
def hash_file(path: Path) -> dict[str, str]:
    """Compute MD5, SHA-1, SHA-256 and BLAKE2b-512 hex digests of a local file."""
    hashers = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256(),
        "blake2b": hashlib.blake2b(),
    }
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(HASH_CHUNK_BYTES)
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


# -- magic-byte type detection ------------------------------------------------
def detect_magic(head: bytes) -> tuple[str, str]:
    """Return (family, human description) for the leading bytes of a file."""
    if not head:
        return "empty", "Empty file (no bytes to inspect)"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "PNG image"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg", "JPEG image"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif", "GIF image"
    if head.startswith(b"%PDF-"):
        return "pdf", "PDF document"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip", "ZIP archive/container (also used by OOXML, ODF, APK, JAR and EPUB)"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole", "OLE2 compound document (legacy MS Office, MSI, ...)"
    if head.startswith(b"\x7fELF"):
        return "elf", "ELF executable/library"
    if head.startswith(b"MZ"):
        confirmed = False
        if len(head) >= 0x40:
            offset = int.from_bytes(head[0x3C:0x40], "little")
            if 0 < offset and offset + 4 <= len(head) and head[offset:offset + 4] == b"PE\x00\x00":
                confirmed = True
        if confirmed:
            return "pe", "PE executable (Windows)"
        return "pe", "MZ/DOS executable (PE header not confirmed in the first bytes)"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        brand_text = brand.decode("ascii", "replace") if all(32 <= b < 127 for b in brand) else brand.hex()
        return "isobmff", f"ISO Base Media/MP4-family container (ftyp brand '{brand_text}')"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return "matroska", "Matroska/WebM media container"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar", "RAR archive"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z", "7-Zip archive"
    if head.startswith(b"\x1f\x8b"):
        return "gzip", "gzip compressed data"
    if len(head) >= 4 and head[:3] == b"BZh" and head[3:4].isdigit():
        return "bzip2", "bzip2 compressed data"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz", "XZ compressed data"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd", "Zstandard compressed data"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "tiff", "TIFF image"
    if len(head) >= 12 and head[:4] == b"RIFF":
        form = head[8:12]
        if form == b"WEBP":
            return "webp", "WebP image"
        if form == b"WAVE":
            return "wav", "WAV audio"
        if form == b"AVI ":
            return "avi", "AVI video"
        return "riff", f"RIFF container (unrecognised form {form.decode('ascii', 'replace')!r})"
    if len(head) >= 18 and head[:2] == b"BM" and head[6:10] == b"\x00\x00\x00\x00":
        dib_size = int.from_bytes(head[14:18], "little")
        if dib_size in {12, 40, 52, 56, 64, 108, 124}:
            return "bmp", "BMP image"
    if head.startswith(b"OggS"):
        return "ogg", "Ogg container (audio/video)"
    if head.startswith(b"fLaC"):
        return "flac", "FLAC audio"
    if head.startswith(b"ID3"):
        return "mp3", "MP3/MPEG audio (ID3 tag)"
    if len(head) >= 3 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0:
        version_bits = (head[1] >> 3) & 0x03
        layer_bits = (head[1] >> 1) & 0x03
        bitrate_index = (head[2] >> 4) & 0x0F
        sample_index = (head[2] >> 2) & 0x03
        if version_bits != 1 and layer_bits != 0 and bitrate_index not in (0, 15) and sample_index != 3:
            return "mp3", "MPEG audio (frame sync)"
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite", "SQLite 3 database"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho", "Mach-O executable"
    if len(head) >= 263 and head[257:262] == b"ustar":
        return "tar", "POSIX tar archive"
    sample = head[:HEAD_BYTES]
    if b"\x00" not in sample:
        text = sample.decode("utf-8", errors="replace")
        if text.count("\ufffd") <= 2:
            stripped = text.lstrip("\ufeff \t\r\n").lower()
            if stripped.startswith("<!doctype html") or stripped.startswith("<html"):
                return "html", "HTML document"
            if stripped.startswith("<?xml"):
                return "xml", "XML document"
            if stripped.startswith("<svg"):
                return "xml", "SVG image (XML)"
            printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
            if text and printable / len(text) >= 0.85:
                return "text", "Text (UTF-8/ASCII compatible)"
    return "unknown", "Unrecognised magic bytes"


def extension_check(filename: str, family: str) -> dict[str, Any]:
    """Compare the filename extension with the detected magic-byte family."""
    suffix = Path(filename).suffix.lower()
    expected = _EXT_FAMILIES.get(suffix)
    if family in {"unknown", "empty"} or not expected:
        return {
            "extension": suffix or "(none)",
            "expected": sorted(expected) if expected else [],
            "mismatch": False,
            "known": bool(expected),
        }
    return {
        "extension": suffix,
        "expected": sorted(expected),
        "mismatch": family not in expected,
        "known": True,
    }


# -- exiftool -----------------------------------------------------------------
def _split_metadata_key(key: str) -> str:
    """Return the field-name part of an exiftool -G1 key ('EXIF:GPSLatitude' -> 'GPSLatitude')."""
    return key.rsplit(":", 1)[-1]


def _first_field(metadata: dict[str, Any], *names: str) -> Any:
    for name in names:
        wanted = name.lower()
        for key, value in metadata.items():
            if _split_metadata_key(str(key)).lower() == wanted and value not in (None, ""):
                return value
    return None


def _display_value(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def exiftool_metadata(path: Path) -> tuple[dict[str, Any] | None, str]:
    """Run read-only ``exiftool -j -n -G1`` on ``path``.

    Returns ``(metadata, error)``; ``error == "missing"`` means exiftool is not
    on PATH. A non-empty error with parsed metadata means exiftool complained
    (exit status) but still emitted usable JSON.
    """
    binary = shutil.which("exiftool")
    if not binary:
        return None, "missing"
    try:
        proc = subprocess.run(
            [binary, "-j", "-n", "-G1", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=EXIFTOOL_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"exiftool timed out after {EXIFTOOL_TIMEOUT_S}s"
    except OSError as exc:
        return None, f"exiftool could not be started: {exc}"
    stdout = proc.stdout or ""
    stderr = (proc.stderr or "").strip()
    metadata: dict[str, Any] | None = None
    parse_error = ""
    if stdout.strip():
        try:
            parsed = json.loads(stdout)
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                metadata = {str(key): value for key, value in parsed[0].items()}
            else:
                parse_error = "exiftool JSON was not a non-empty list of objects"
        except (json.JSONDecodeError, ValueError) as exc:
            parse_error = f"exiftool returned invalid JSON: {exc}"
    if proc.returncode != 0:
        detail = stderr
        if metadata and not detail:
            for key, value in metadata.items():
                if _split_metadata_key(str(key)).lower() == "error" and isinstance(value, str):
                    detail = value
                    break
        detail = truncate(detail or parse_error or f"exit status {proc.returncode}", 240)
        return metadata, f"exiftool exited {proc.returncode}: {detail}"
    if metadata is None:
        return None, parse_error or "exiftool produced no JSON metadata"
    return metadata, ""


def _coord_number(value: Any) -> float | None:
    """Parse an exiftool numeric, decimal+hemisphere, or DMS coordinate value."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(float(value)) else None
    text = str(value).strip()
    if not text:
        return None
    simple = re.fullmatch(r"([+-]?\d+(?:\.\d+)?)\s*([NSEW])?", text, re.IGNORECASE)
    if simple:
        number = float(simple.group(1))
        if (simple.group(2) or "").upper() in ("S", "W"):
            number = -abs(number)
        return number if math.isfinite(number) else None
    dms = re.fullmatch(
        r"(\d+(?:\.\d+)?)\s*deg\s*(?:(\d+(?:\.\d+)?)\s*')?\s*(?:(\d+(?:\.\d+)?)\s*\")?\s*([NSEW])?",
        text,
        re.IGNORECASE,
    )
    if dms:
        number = (float(dms.group(1)) + float(dms.group(2) or 0) / 60.0
                  + float(dms.group(3) or 0) / 3600.0)
        if (dms.group(4) or "").upper() in ("S", "W"):
            number = -number
        return number
    return None


def _parse_gps_position(text: str) -> tuple[float, float] | None:
    """Parse a Composite:GPSPosition string (decimal pair or DMS pair)."""
    if "," in text:
        left, right = text.split(",", 1)
        lat = _coord_number(left)
        lon = _coord_number(right)
    else:
        match = re.fullmatch(r"\s*([+-]?\d+(?:\.\d+)?)[\s,]+([+-]?\d+(?:\.\d+)?)\s*", text)
        if not match:
            return None
        lat, lon = float(match.group(1)), float(match.group(2))
    if lat is None or lon is None:
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    return lat, lon


def extract_gps(metadata: dict[str, Any]) -> tuple[float, float] | None:
    """Extract decimal (lat, lon) from exiftool metadata, handling refs and signs."""
    if not isinstance(metadata, dict):
        return None
    lat_raw = _first_field(metadata, "GPSLatitude")
    lon_raw = _first_field(metadata, "GPSLongitude")
    if lat_raw is None or lon_raw is None:
        position = _first_field(metadata, "GPSPosition")
        if isinstance(position, str):
            return _parse_gps_position(position)
        return None
    lat = _coord_number(lat_raw)
    lon = _coord_number(lon_raw)
    if lat is None or lon is None:
        return None
    lat_ref = str(_first_field(metadata, "GPSLatitudeRef") or "").strip().upper()[:1]
    lon_ref = str(_first_field(metadata, "GPSLongitudeRef") or "").strip().upper()[:1]
    if lat_ref == "S":
        lat = -abs(lat)
    elif lat_ref == "N":
        lat = abs(lat)
    if lon_ref == "W":
        lon = -abs(lon)
    elif lon_ref == "E":
        lon = abs(lon)
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    return lat, lon


_PLACE_FIELDS = (
    "City", "Town", "Village", "Location", "Sublocation", "Sub-location",
    "State", "Province", "Country",
)


def extract_place(metadata: dict[str, Any]) -> str:
    """Compose a place-name string from embedded exiftool metadata, if present."""
    parts: list[str] = []
    seen: set[str] = set()
    for field_name in _PLACE_FIELDS:
        value = _first_field(metadata, field_name)
        if not isinstance(value, str):
            continue
        text = " ".join(value.split())
        if text and len(text) <= 120 and text.lower() not in seen:
            seen.add(text.lower())
            parts.append(text)
    return ", ".join(parts[:5])


def gps_links(lat: float, lon: float) -> list[tuple[str, str]]:
    """Return (label, URL) pairs for OpenStreetMap and Google Maps at ``lat,lon``."""
    lat_text, lon_text = f"{lat:.6f}", f"{lon:.6f}"
    return [
        ("OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat_text}&mlon={lon_text}"
                          f"#map=16/{lat_text}/{lon_text}"),
        ("Google Maps", f"https://www.google.com/maps/search/?api=1&query={lat_text},{lon_text}"),
    ]


# -- VirusTotal parsing -------------------------------------------------------
def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _epoch_utc(timestamp: int | None) -> str:
    if timestamp is None:
        return "unknown"
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "unknown"


def parse_virustotal_file(payload: Any) -> dict[str, Any]:
    """Parse a VirusTotal v3 ``/files/{hash}`` response into detection summary fields."""
    if not isinstance(payload, dict):
        raise ValueError("unexpected VirusTotal response (expected a JSON object)")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise ValueError("VirusTotal response has no data object")
    attrs = data.get("attributes")
    if not isinstance(attrs, dict):
        raise ValueError("VirusTotal response has no attributes object")
    raw_stats = attrs.get("last_analysis_stats")
    stats = raw_stats if isinstance(raw_stats, dict) else {}
    results = attrs.get("last_analysis_results")
    results = results if isinstance(results, dict) else {}
    keys = ("malicious", "suspicious", "harmless", "undetected", "timeout")
    counts = {key: _as_int(stats.get(key)) or 0 for key in keys}
    if not stats and results:
        for entry in results.values():
            if isinstance(entry, dict):
                category = str(entry.get("category") or "")
                if category in counts:
                    counts[category] += 1
    detections: list[tuple[str, str]] = []
    for engine, entry in results.items():
        if not isinstance(entry, dict):
            continue
        category = str(entry.get("category") or "")
        if category in ("malicious", "suspicious"):
            detections.append((str(engine), str(entry.get("result") or category)))
    names_raw = attrs.get("names")
    names = [str(name) for name in names_raw[:10] if isinstance(name, str)] if isinstance(names_raw, list) else []
    threat_label = ""
    threat = attrs.get("popular_threat_classification")
    if isinstance(threat, dict) and isinstance(threat.get("suggested_threat_label"), str):
        threat_label = threat["suggested_threat_label"]
    return {
        "stats": counts,
        "detections": detections[:20],
        "names": names,
        "meaningful_name": attrs.get("meaningful_name") if isinstance(attrs.get("meaningful_name"), str) else "",
        "type_description": (attrs.get("type_description")
                             if isinstance(attrs.get("type_description"), str) else ""),
        "last_analysis_date": _as_int(attrs.get("last_analysis_date")),
        "first_submission_date": _as_int(attrs.get("first_submission_date")),
        "reputation": _as_int(attrs.get("reputation")),
        "threat_label": threat_label,
    }


class FileMetaModule(OSINTModule):
    """Read-only local file forensics: hashes, type, EXIF/GPS and optional VirusTotal."""

    key = "filemeta"
    name = "FILE METADATA"
    description = "Hashes, magic-byte type detection, exiftool metadata/GPS and optional VirusTotal lookup."
    category = "specialized"
    target_label = "FILE PATH"
    option_help = {
        "path": "Local file path to inspect; overrides TARGET when set.",
        "metadata_limit": f"Maximum exiftool metadata rows to display (default {DEFAULT_METADATA_LIMIT}).",
    }
    order = 30

    def run(self, ctx: ModuleContext, target: str, options: dict[str, Any] | None = None) -> ModuleResult:
        options = options or {}
        raw = strip_ansi(target if target is not None else "").strip()
        option_path = options.get("path")
        if option_path is not None and str(option_path).strip():
            raw = strip_ansi(option_path).strip()
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
            raw = raw[1:-1].strip()
        res = self.result(raw)
        if not raw:
            return res.fail("a local file path is required (pass it as TARGET or options={'path': ...})")
        limit = self._metadata_limit(options)
        path = Path(raw).expanduser()
        try:
            path = path.resolve()
        except OSError:
            path = path.absolute()
        if path.is_dir():
            return res.fail(f"target is a directory, not a file: {path}")
        if not path.is_file():
            if path.exists():
                return res.fail(f"target is not a regular file: {path}")
            return res.fail(f"file not found: {path}")
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                head = handle.read(HEAD_BYTES)
            hashes = hash_file(path)
        except (OSError, ValueError) as exc:
            return res.fail(f"cannot read file: {exc}")

        try:
            mime, encoding = mimetypes.guess_type(str(path))
        except Exception:  # noqa: BLE001 - mimetypes is best-effort
            mime, encoding = None, None
        mime_note = mime or "unknown"
        if encoding:
            mime_note += f" (content-encoding: {encoding})"
        family, description = detect_magic(head)
        verdict = extension_check(path.name, family)
        res.raw.update({
            "path": str(path),
            "size_bytes": size,
            "hashes": dict(hashes),
            "magic_family": family,
            "magic_description": description,
            "mime_guess": mime,
            "extension": verdict["extension"],
            "extension_mismatch": verdict["mismatch"],
        })

        res.add_section("FILE", [
            f"Path: {path}",
            f"Name: {path.name}",
            f"Size: {size} bytes",
            f"MIME type (mimetypes guess from extension): {mime_note}",
        ])
        res.add_finding(
            "file", str(path), "local filesystem (read-only)", confidence="high",
            detail=f"{description}; {size} bytes; MIME guess {mime or 'unknown'}",
        )
        type_lines = [
            f"Magic-byte type: {description}",
            f"Detected family: {family}",
            f"Extension: {verdict['extension']}",
        ]
        if verdict["mismatch"]:
            type_lines.append(
                f"EXTENSION MISMATCH: extension expects {', '.join(verdict['expected'])} "
                f"but magic bytes show {family}"
            )
        elif verdict["known"]:
            type_lines.append("Extension consistency: extension is consistent with detected magic bytes")
        else:
            type_lines.append("Extension consistency: not assessed (unknown extension or unrecognised magic)")
        res.add_section("TYPE", type_lines)

        res.add_section("HASHES", [
            f"MD5: {hashes['md5']}",
            f"SHA-1: {hashes['sha1']}",
            f"SHA-256: {hashes['sha256']}",
            f"BLAKE2b-512: {hashes['blake2b']}",
            "MD5/SHA-1 are listed for matching only; prefer SHA-256/BLAKE2b for integrity checks.",
        ])
        for algorithm, label in (("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"),
                                 ("blake2b", "BLAKE2b-512")):
            res.add_finding(
                "hash", hashes[algorithm], "local file (computed)", confidence="high",
                detail=f"{label} of {path.name}",
            )

        metadata: dict[str, Any] | None = None
        tool_error = ""
        try:
            metadata, tool_error = exiftool_metadata(path)
        except Exception as exc:  # noqa: BLE001 - defensive; expected errors are handled in the helper
            tool_error = f"unexpected exiftool failure: {exc}"
        place = ""
        gps: tuple[float, float] | None = None
        if tool_error == "missing":
            res.add_section("METADATA", [
                "exiftool was not found on PATH; metadata extraction skipped "
                "(hashes and type detection were still performed).",
            ])
        elif metadata is None:
            message = tool_error or "exiftool produced no metadata"
            res.error(f"metadata: {message}")
            res.add_section("METADATA", [f"Metadata extraction failed: {message}"])
        else:
            if tool_error:
                res.error(f"metadata: {tool_error}")
            res.raw["exiftool"] = metadata
            rows = [
                (str(key), value) for key, value in metadata.items()
                if _split_metadata_key(str(key)) not in {"SourceFile", "Directory"}
            ]
            shown = rows[:limit]
            lines = [f"{key} :: {truncate(_display_value(value), 300)}" for key, value in shown]
            if not rows:
                lines = ["exiftool returned no metadata rows."]
            if len(rows) > len(shown):
                lines.append(
                    f"… {len(rows) - len(shown)} more metadata row(s) not shown (metadata_limit={limit})"
                )
            res.add_section("METADATA", lines)
            try:
                place = extract_place(metadata)
                gps = extract_gps(metadata)
            except Exception as exc:  # noqa: BLE001 - never fail the module on odd metadata
                res.error(f"metadata parsing: {exc}")

        geo_lines: list[str] = []
        if gps is not None:
            lat, lon = gps
            coordinate = f"{lat:.6f}, {lon:.6f}"
            links = gps_links(lat, lon)
            geo_lines.extend([
                f"GPS coordinates (decimal): {coordinate}",
                "Source: embedded EXIF/XMP metadata read by exiftool; metadata is self-asserted and may be edited.",
            ])
            for label, link in links:
                geo_lines.append(f"{label}: {link}")
            res.add_finding(
                "coordinate", coordinate, "exiftool (embedded GPS metadata)", confidence="medium",
                detail="self-asserted embedded metadata; not independently verified",
            )
            for label, link in links:
                res.add_finding(
                    "url", link, "filemeta (map link)", confidence="high",
                    detail=f"{label} map link for GPS coordinates",
                )
            if place:
                geo_lines.append(f"Place metadata: {place}")
                res.add_finding(
                    "location", truncate(place, 200), "exiftool (embedded metadata)", confidence="medium",
                    detail="place name from embedded metadata (self-asserted)",
                )
            else:
                res.add_finding(
                    "location", coordinate, "exiftool (embedded GPS metadata)", confidence="medium",
                    detail="GPS position only; no place name in embedded metadata",
                )
        elif place:
            geo_lines.append(f"Place metadata: {place}")
            res.add_finding(
                "location", truncate(place, 200), "exiftool (embedded metadata)", confidence="medium",
                detail="place name from embedded metadata (self-asserted); no GPS coordinates present",
            )
        if not geo_lines:
            if metadata is not None:
                geo_lines.append("No GPS coordinates or place-name fields found in the embedded metadata.")
            else:
                geo_lines.append("Not extracted (metadata unavailable).")
        res.add_section("GEOLOCATION", geo_lines)

        self._virustotal(ctx, res, hashes["sha256"])
        return res

    @staticmethod
    def _metadata_limit(options: dict[str, Any]) -> int:
        try:
            limit = int(options.get("metadata_limit", DEFAULT_METADATA_LIMIT))
        except (TypeError, ValueError):
            limit = DEFAULT_METADATA_LIMIT
        return max(0, min(limit, 500))

    def _virustotal(self, ctx: ModuleContext, res: ModuleResult, sha256: str) -> None:
        key = getattr(ctx.config, "virustotal_api_key", None)
        if not key:
            res.add_section("VIRUSTOTAL", [
                "VirusTotal API key not configured (config.virustotal_api_key / JIHAZ_VIRUSTOTAL_API_KEY); "
                "hash lookup skipped.",
                "No file was uploaded; this module never uploads file contents.",
            ])
            return
        try:
            payload = ctx.http.get_json(
                _VT_URL.format(sha256=sha256),
                headers={"x-apikey": str(key), "Accept": "application/json"},
            )
        except Exception as exc:  # noqa: BLE001 - per-source failure
            status = getattr(exc, "status", None)
            if status == 404:
                res.raw["virustotal"] = {"found": False}
                res.add_section("VIRUSTOTAL", [
                    "SHA-256 not found in VirusTotal (HTTP 404). Absence from VirusTotal does not imply the file "
                    "is clean.",
                ])
                return
            res.error(f"VirusTotal: {exc}")
            res.add_section("VIRUSTOTAL", [f"VirusTotal lookup failed: {exc}"])
            return
        try:
            info = parse_virustotal_file(payload)
        except ValueError as exc:
            res.error(f"VirusTotal: {exc}")
            res.add_section("VIRUSTOTAL", [f"VirusTotal response could not be parsed: {exc}"])
            return
        stats = info["stats"]
        res.raw["virustotal"] = {
            "found": True,
            "stats": dict(stats),
            "meaningful_name": info["meaningful_name"],
            "threat_label": info["threat_label"],
        }
        lines = [
            f"Malicious: {stats['malicious']} | Suspicious: {stats['suspicious']} | Harmless: {stats['harmless']} | "
            f"Undetected: {stats['undetected']} | Timeout: {stats['timeout']}",
            f"Source: https://www.virustotal.com/gui/file/{sha256}",
        ]
        if info["meaningful_name"]:
            lines.append(f"Meaningful name: {info['meaningful_name']}")
        if info["names"]:
            lines.append(f"Known names: {', '.join(info['names'])}")
        if info["type_description"]:
            lines.append(f"File type (VirusTotal): {info['type_description']}")
        if info["threat_label"]:
            lines.append(f"Threat label: {info['threat_label']}")
        if info["reputation"] is not None:
            lines.append(f"Reputation score (VirusTotal): {info['reputation']}")
        if info["first_submission_date"] is not None:
            lines.append(f"First submission: {_epoch_utc(info['first_submission_date'])}")
        if info["last_analysis_date"] is not None:
            lines.append(f"Last analysis: {_epoch_utc(info['last_analysis_date'])}")
        if info["detections"]:
            lines.append("Detections (engine: result), capped at 20:")
            lines.extend(f"  {engine}: {result}" for engine, result in info["detections"])
        else:
            lines.append("No malicious/suspicious engine detections in the last analysis.")
        lines.append("Note: VirusTotal results are third-party opinions; no file contents were uploaded by JIHĀZ.")
        res.add_section("VIRUSTOTAL", lines)


MODULE = FileMetaModule()
