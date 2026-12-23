"""External engine wrappers for JIHĀZ.

Engines: ``maigret``, ``holehe``, ``bbot``, ``IG-detective``, ``SpiderFoot`` and the
optional red-team/OSINT recon adapters ``subfinder``, ``assetfinder``, ``amass``,
``sherlock`` and ``theHarvester``.

Rules:
* Nothing in this module installs binaries; missing tools are reported clearly.
* Commands are argv lists (never ``shell=True``) built from validated targets.
* Tool output is streamed into ``<case_dir>/<tool>.log`` and optionally echoed.
* When Tor routing is enabled the command is wrapped in ``proxychains4 -q``;
  if proxychains4 is missing the tool is refused instead of leaking to clearnet.
* Findings are extracted only from structured artifacts the tool itself wrote
  (maigret JSON, holehe CSV, bbot output.json) or, for tools that only print to
  stdout, from their own captured log/output file (subfinder, assetfinder, amass,
  sherlock, theHarvester); otherwise only the target finding and the raw log
  are kept.
* SpiderFoot starts a local server on 127.0.0.1:5001 in its own session; an
  already-running server is reused and never killed.
"""
from __future__ import annotations

import csv
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .modules.base import Finding
from .net import TorUnavailable
from .util import (
    normalize_domain,
    normalize_email,
    normalize_username,
    parse_ip,
    strip_ansi,
    utc_iso,
    validate_http_url,
)

MAX_PARSED_FINDINGS = 2000
SPIDERFOOT_HOST = "127.0.0.1"
SPIDERFOOT_PORT = 5001
SPIDERFOOT_URL = f"http://{SPIDERFOOT_HOST}:{SPIDERFOOT_PORT}"

ENGINES: dict[str, dict[str, Any]] = {
    "maigret": {
        "label": "Maigret",
        "binary": ("maigret",),
        "description": "Username search across 3,000+ sites (HTML + JSON report in the case dir).",
        "target_label": "USERNAME",
        "target_kind": "username",
        "interactive": False,
    },
    "holehe": {
        "label": "Holehe",
        "binary": ("holehe",),
        "description": "Checks whether an email is registered on 120+ sites (CSV artifact parsed).",
        "target_label": "EMAIL",
        "target_kind": "email",
        "interactive": False,
    },
    "bbot": {
        "label": "BBOT",
        "binary": ("bbot",),
        "description": "Domain attack-surface scan (subdomains, IPs, URLs) with JSON artifacts.",
        "target_label": "DOMAIN",
        "target_kind": "domain",
        "interactive": False,
    },
    "ig-detective": {
        "label": "IG-detective",
        "binary": ("IG-detective", "ig-detective"),
        "description": "Interactive Instagram OSINT client launched inside the case directory.",
        "target_label": "USERNAME",
        "target_kind": "username",
        "interactive": True,
    },
    "spiderfoot": {
        "label": "SpiderFoot",
        "binary": (),
        "description": "Local SpiderFoot web UI at http://127.0.0.1:5001 (existing server is reused).",
        "target_label": "TARGET (optional)",
        "target_kind": "optional",
        "interactive": False,
    },
    "subfinder": {
        "label": "Subfinder",
        "binary": ("subfinder",),
        "description": "Passive subdomain enumeration; subfinder output file is parsed.",
        "target_label": "DOMAIN",
        "target_kind": "domain",
        "interactive": False,
    },
    "assetfinder": {
        "label": "Assetfinder",
        "binary": ("assetfinder",),
        "description": "Passive subdomain enumeration (assetfinder --subs-only stdout parsed).",
        "target_label": "DOMAIN",
        "target_kind": "domain",
        "interactive": False,
    },
    "amass": {
        "label": "Amass",
        "binary": ("amass",),
        "description": "Passive OWASP Amass subdomain/asset enumeration; output file is parsed.",
        "target_label": "DOMAIN",
        "target_kind": "domain",
        "interactive": False,
    },
    "sherlock": {
        "label": "Sherlock",
        "binary": ("sherlock",),
        "description": "Username search across social networks; claimed profile URLs are parsed.",
        "target_label": "USERNAME",
        "target_kind": "username",
        "interactive": False,
    },
    "theharvester": {
        "label": "theHarvester",
        "binary": ("theHarvester", "theharvester"),
        "description": "Optional email/subdomain harvesting; emails and hosts from the log are parsed.",
        "target_label": "DOMAIN",
        "target_kind": "domain",
        "interactive": False,
    },
}

TOOL_ALIASES: dict[str, str] = {
    "maigret": "maigret",
    "holehe": "holehe",
    "bbot": "bbot",
    "ig-detective": "ig-detective",
    "igdetective": "ig-detective",
    "ig": "ig-detective",
    "spiderfoot": "spiderfoot",
    "spiderfoot-ui": "spiderfoot",
    "subfinder": "subfinder",
    "assetfinder": "assetfinder",
    "asset-finder": "assetfinder",
    "amass": "amass",
    "sherlock": "sherlock",
    "sherlock-project": "sherlock",
    "theharvester": "theharvester",
    "the-harvester": "theharvester",
    "harvester": "theharvester",
}

# Presets we accept for bbot (validated against a fixed allow-list, not shell text).
BBOT_PRESETS: tuple[str, ...] = (
    "subdomain-enum",
    "kitchen-sink",
    "web",
    "web-heavy",
    "web-screenshots",
    "spider",
    "spider-heavy",
    "wayback",
    "wayback-heavy",
    "tech-detect",
    "email-enum",
    "cloud-enum",
    "fast",
)

SUPPORT_TOOLS: tuple[tuple[str, str], ...] = (
    ("proxychains4", "required to route external engines through Tor"),
    ("curl", "Tor transport used by HttpClient"),
    ("exiftool", "file metadata (used by the filemeta module)"),
    ("ollama", "local AI synthesis"),
    ("systemctl", "optional Tor service start (only if allow_sudo_tor_start)"),
)

_VERSION_CACHE: dict[str, str] = {}


class ExternalToolError(ValueError):
    """Raised when an external tool is unavailable or misconfigured."""


@dataclass
class ExternalResult:
    """Outcome of one external engine invocation."""

    tool: str
    target: str
    status: str = "ok"
    exit_code: int | None = None
    log_path: str = ""
    artifacts: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    sections: dict[str, list[str]] = field(default_factory=dict)
    command: list[str] = field(default_factory=list)
    duration_ms: int = 0
    raw: dict[str, Any] = field(default_factory=dict)

    def add_error(self, message: Any) -> None:
        text = str(message)
        if text and text not in self.errors:
            self.errors.append(text)

    def section(self, name: str, items: list[Any]) -> None:
        lines = self.sections.setdefault(str(name), [])
        for item in items or []:
            lines.append("" if item is None else str(item))

    def to_dict(self) -> dict[str, Any]:
        from dataclasses import asdict

        return asdict(self)


# -- tool discovery -------------------------------------------------------------
def resolve_tool(name: str) -> str:
    """Resolve a user-supplied engine name/alias; raise ValueError if unknown."""
    raw = strip_ansi(name or "").strip().lower().replace("_", "-")
    key = TOOL_ALIASES.get(raw)
    if key is None:
        raise ExternalToolError(
            f"unknown external tool: {name!r} (available: {', '.join(ENGINES)})"
        )
    return key


def spiderfoot_install() -> dict[str, Any]:
    """Locate a local SpiderFoot checkout (no install, no network)."""
    candidates: list[Path] = []
    env_dir = os.environ.get("JIHAZ_SPIDERFOOT_DIR") or os.environ.get("SPIDERFOOT_DIR")
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    candidates.append(Path.home() / ".local" / "share" / "spiderfoot")
    for directory in candidates:
        script = directory / "sf.py"
        if script.is_file():
            venv_py = directory / ".venv" / "bin" / "python"
            python = str(venv_py) if venv_py.is_file() else (shutil.which("python3") or sys.executable)
            return {"available": True, "dir": directory, "script": script, "python": python}
    fallback = candidates[-1]
    return {"available": False, "dir": fallback, "script": fallback / "sf.py", "python": ""}


def find_tool(tool: str) -> str | None:
    """Return the resolved binary path for an engine, or None when absent."""
    key = resolve_tool(tool)
    if key == "spiderfoot":
        info = spiderfoot_install()
        return str(info["script"]) if info["available"] else None
    for candidate in ENGINES[key]["binary"]:
        path = shutil.which(candidate)
        if path:
            return path
    return None


def _run_version(cmd: list[str], *, timeout: float = 8.0) -> str:
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def _version_for(key: str, path: str) -> str:
    if key in _VERSION_CACHE:
        return _VERSION_CACHE[key]
    version = ""
    try:
        if key == "maigret":
            match = re.search(r"maigret\s+([0-9][\w.\-]*)", _run_version([path, "--version"]))
            version = match.group(1) if match else ""
        elif key == "holehe":
            match = re.search(r"holehe\s+v?([0-9][\w.\-]*)", _run_version([path, "--help"]), re.I)
            version = match.group(1) if match else ""
        elif key == "bbot":
            matches = re.findall(r"\b(\d+\.\d+(?:\.\d+)?)\b", _run_version([path, "--version"], timeout=15.0))
            version = matches[-1] if matches else ""
        elif key == "spiderfoot":
            version_file = Path(path).parent / "VERSION"
            if version_file.is_file():
                text = version_file.read_text(encoding="utf-8", errors="replace").strip()
                match = re.search(r"([0-9][\w.\-]*)", text)
                version = match.group(1) if match else text[:40]
        elif key == "subfinder":
            match = re.search(r"v?([0-9][\w.\-]*)", _run_version([path, "-version"]))
            version = match.group(1) if match else ""
        elif key == "amass":
            match = re.search(r"v?([0-9][\w.\-]*)", _run_version([path, "-version"]))
            version = match.group(1) if match else ""
        elif key == "sherlock":
            match = re.search(r"sherlock\s+v?([0-9][\w.\-]*)", _run_version([path, "--version"]), re.I)
            version = match.group(1) if match else ""
        elif key == "theharvester":
            match = re.search(r"v?([0-9]+\.[0-9][\w.\-]*)", _run_version([path, "--help"], timeout=10.0))
            version = match.group(1) if match else ""
        # assetfinder has no version flag; probing its help is not useful.
        # IG-detective is an interactive menu program: never probe it with flags.
    except Exception:  # noqa: BLE001 - version probing is best effort
        version = ""
    _VERSION_CACHE[key] = version
    return version


def available_tools(*, versions: bool = True, refresh: bool = False) -> list[dict[str, Any]]:
    """Describe the external engines: availability, path, version, target label."""
    if refresh:
        _VERSION_CACHE.clear()
    result: list[dict[str, Any]] = []
    for key, meta in ENGINES.items():
        path = find_tool(key)
        item: dict[str, Any] = {
            "name": key,
            "label": meta["label"],
            "available": bool(path),
            "path": path or "",
            "version": _version_for(key, path) if (path and versions) else "",
            "description": meta["description"],
            "target_label": meta["target_label"],
            "needs_target": meta["target_kind"] != "optional",
            "interactive": bool(meta.get("interactive")),
        }
        result.append(item)
    return result


def support_status() -> list[dict[str, Any]]:
    """Status of helper binaries (never fails, no network)."""
    rows: list[dict[str, Any]] = []
    for name, purpose in SUPPORT_TOOLS:
        path = shutil.which(name)
        rows.append({"name": name, "available": bool(path), "path": path or "", "purpose": purpose})
    return rows


def target_finding(tool: str, target: str) -> Finding | None:
    """The operator-supplied target recorded as a finding (not tool output)."""
    kind = ENGINES[resolve_tool(tool)]["target_kind"]
    etype = {"username": "username", "email": "email", "domain": "domain"}.get(kind)
    if not etype:
        return None
    detail = "operator-supplied target"
    if kind == "username" and tool == "ig-detective":
        detail = "operator-supplied target (IG-detective asks for the account inside its own menu)"
    return Finding(etype, target, "target", confidence="high", detail=detail)


def validate_target(tool: str, target: str) -> str:
    """Validate/normalise the target for an engine; raise ValueError if invalid."""
    key = resolve_tool(tool)
    kind = ENGINES[key]["target_kind"]
    raw = strip_ansi(target or "").strip()
    if kind == "username":
        return normalize_username(raw)
    if kind == "email":
        return normalize_email(raw)
    if kind == "domain":
        return normalize_domain(raw)
    if kind == "optional":
        if not raw:
            return f"{SPIDERFOOT_HOST}:{SPIDERFOOT_PORT}"
        return re.sub(r"[\x00-\x1f\x7f]", "", raw)[:120]
    raise ValueError(f"unsupported target kind for {key!r}")


def validate_options(tool: str, options: dict[str, Any] | None) -> dict[str, str]:
    """Validate engine options before anything runs (bbot preset allow-list)."""
    key = resolve_tool(tool)
    opts = {str(k): ("" if v is None else str(v)) for k, v in (options or {}).items()}
    if key == "bbot":
        preset = (opts.get("preset") or "subdomain-enum").strip().lower()
        if preset not in BBOT_PRESETS:
            raise ExternalToolError(
                f"invalid bbot preset {preset!r}; choose one of: {', '.join(BBOT_PRESETS)}"
            )
    return opts


# -- Tor / preflight ------------------------------------------------------------
def require_proxychains(tool: str) -> None:
    """Refuse to run a network tool when Tor is on but proxychains4 is absent."""
    if not shutil.which("proxychains4"):
        raise TorUnavailable(
            f"Tor is enabled but proxychains4 is not installed; refusing to run {tool} because it "
            "would leak traffic to clearnet. Install proxychains4 or disable Tor routing."
        )


def wrap_for_tor(cmd: list[str], http: Any = None, *, tool: str = "") -> list[str]:
    """Prefix ``proxychains4 -q`` when Tor routing is enabled; else return cmd."""
    if http is None or not getattr(http, "tor_enabled", False):
        return list(cmd)
    require_proxychains(tool or (cmd[0] if cmd else "external tool"))
    return ["proxychains4", "-q", *cmd]


def preflight_tool(tool: str, *, http: Any = None, options: dict[str, Any] | None = None) -> str:
    """Verify the engine exists, options are valid and proxychains is present under Tor."""
    key = resolve_tool(tool)
    validate_options(key, options)
    if not find_tool(key):
        if key == "spiderfoot":
            info = spiderfoot_install()
            raise ExternalToolError(
                f"SpiderFoot is not installed at {info['dir']} (expected sf.py; set "
                "JIHAZ_SPIDERFOOT_DIR to your checkout). Nothing was installed automatically."
            )
        binaries = ", ".join(ENGINES[key]["binary"])
        raise ExternalToolError(
            f"{ENGINES[key]['label']} is not installed (no {binaries} in PATH). "
            "Nothing was installed automatically."
        )
    if http is not None and getattr(http, "tor_enabled", False):
        require_proxychains(key)
    return key


# -- command construction -------------------------------------------------------
def build_command(
    tool: str,
    target: str,
    case_dir: str | Path,
    *,
    options: dict[str, Any] | None = None,
) -> list[str]:
    """Build a safe argv list for an engine (no shell)."""
    key = resolve_tool(tool)
    if key == "spiderfoot":
        raise ValueError("SpiderFoot is a local server; use launch_spiderfoot() instead of build_command()")
    binary = find_tool(key)
    if not binary:
        raise ExternalToolError(
            f"{ENGINES[key]['label']} is not installed. Nothing was installed automatically."
        )
    normalized = validate_target(key, target)
    case_path = str(Path(case_dir))
    opts = validate_options(key, options)
    if key == "maigret":
        return [
            binary,
            normalized,
            "--html",
            "--json",
            "simple",
            "--folderoutput",
            case_path,
            "--no-color",
            "--no-progressbar",
        ]
    if key == "holehe":
        return [binary, normalized, "--only-used", "--no-color", "--no-clear", "-C"]
    if key == "bbot":
        preset = (opts.get("preset") or "subdomain-enum").strip().lower()
        if preset not in BBOT_PRESETS:
            raise ExternalToolError(
                f"invalid bbot preset {preset!r}; choose one of: {', '.join(BBOT_PRESETS)}"
            )
        return [binary, "-t", normalized, "-p", preset, "-o", case_path, "-y", "--no-color"]
    if key == "subfinder":
        output = Path(case_path) / "subfinder.txt"
        return [binary, "-d", normalized, "-o", str(output), "-silent"]
    if key == "assetfinder":
        return [binary, "--subs-only", normalized]
    if key == "amass":
        output = Path(case_path) / "amass.txt"
        return [
            binary,
            "enum",
            "-passive",
            "-d",
            normalized,
            "-o",
            str(output),
            "-timeout",
            "10",
            "-nocolor",
        ]
    if key == "sherlock":
        output = Path(case_path) / "sherlock.txt"
        return [
            binary,
            normalized,
            "--timeout",
            "15",
            "--no-color",
            "--print-found",
            "--local",
            "--output",
            str(output),
        ]
    if key == "theharvester":
        return [binary, "-d", normalized, "-b", "all", "-l", "100"]
    if key == "ig-detective":
        return [binary]
    raise ExternalToolError(f"unsupported external tool: {tool!r}")


# -- process helpers ------------------------------------------------------------
def _console_line(console: Any, text: str) -> None:
    """Print a plain line safely (never interpreted as rich markup)."""
    try:
        from rich.text import Text

        console.print(Text(text))
    except Exception:  # noqa: BLE001
        try:
            print(text)
        except Exception:  # noqa: BLE001
            pass


def _terminate_process(proc: subprocess.Popen[Any], *, timeout: float = 3.0) -> None:
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            pass
    except OSError:
        pass


def _flush_line(
    raw_line: str,
    log: Any,
    console: Any,
    echo: bool,
) -> None:
    """Write one completed output line to the log (and console when echoing)."""
    text = strip_ansi(raw_line.split("\r")[-1].strip())
    if not text:
        return
    log.write(text + "\n")
    log.flush()
    if echo and console is not None:
        _console_line(console, text)


def _stream_command(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    console: Any = None,
    echo: bool = False,
) -> int:
    """Run a command, teeing stdout/stderr into a log file; returns the exit code.

    A KeyboardInterrupt terminates the child and returns 130.
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    code = 1
    with open(log_path, "w", encoding="utf-8", errors="replace") as log:
        log.write(f"$ {shlex.join(cmd)}\n")
        log.write(f"# started {utc_iso()}  cwd={cwd}\n")
        log.flush()
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
            )
        except OSError as exc:
            log.write(f"[failed to launch: {exc}]\n")
            raise ExternalToolError(f"failed to launch {cmd[0]}: {exc}") from exc
        buffer = ""
        try:
            stream = proc.stdout
            while stream is not None:
                chunk = stream.read(4096)
                if not chunk:
                    break
                buffer += chunk.decode("utf-8", errors="replace")
                while "\n" in buffer:
                    raw_line, buffer = buffer.split("\n", 1)
                    _flush_line(raw_line, log, console, echo)
                if len(buffer) > 65536:
                    buffer = buffer[-4096:]
            if buffer.strip():
                _flush_line(buffer, log, console, echo)
            code = proc.wait()
        except KeyboardInterrupt:
            code = 130
            _terminate_process(proc)
            log.write("\n[interrupted by operator]\n")
            log.flush()
            if echo and console is not None:
                _console_line(console, "[!] interrupted by operator — external tool stopped.")
        finally:
            if proc.poll() is None:
                _terminate_process(proc)
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        log.write(f"# finished {utc_iso()}  exit={code}\n")
    return int(code)


def _run_interactive(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    console: Any = None,
    echo: bool = False,
) -> int:
    """Launch a terminal-interactive tool attached to the current TTY."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ExternalToolError(
            "this tool is interactive and needs a terminal; run it from the TUI or an "
            "interactive shell instead of a non-interactive invocation."
        )
    with open(log_path, "a", encoding="utf-8", errors="replace") as log:
        log.write(f"$ {shlex.join(cmd)}\n# {utc_iso()} launching interactive tool in {cwd}\n")
    if echo and console is not None:
        _console_line(console, f"Launching {Path(cmd[0]).name} interactively in {cwd} …")
    code = 1
    try:
        proc = subprocess.Popen(cmd, cwd=str(cwd))
        try:
            code = proc.wait()
        except KeyboardInterrupt:
            _terminate_process(proc)
            code = 130
            if echo and console is not None:
                _console_line(console, "[!] interrupted by operator — external tool stopped.")
    except OSError as exc:
        raise ExternalToolError(f"failed to launch {cmd[0]}: {exc}") from exc
    finally:
        try:
            with open(log_path, "a", encoding="utf-8", errors="replace") as log:
                log.write(f"# {utc_iso()} tool finished with code {code}\n")
        except OSError:
            pass
    return int(code)


# -- artifact parsing -----------------------------------------------------------
def _artifact_patterns(tool: str) -> tuple[str, ...]:
    if tool == "maigret":
        return ("report_*_simple.json",)
    if tool == "holehe":
        return ("holehe_*_results.csv",)
    if tool == "bbot":
        return ("output.json",)
    if tool == "subfinder":
        return ("subfinder.txt",)
    if tool == "assetfinder":
        return ("assetfinder.log",)
    if tool == "amass":
        return ("amass.txt",)
    if tool == "sherlock":
        return ("sherlock.txt",)
    if tool == "theharvester":
        return ("theharvester.log",)
    return ()


def _recent_artifacts(tool: str, case_path: Path, since: float) -> list[Path]:
    found: list[Path] = []
    for pattern in _artifact_patterns(tool):
        try:
            candidates = list(case_path.rglob(pattern))
        except OSError:
            continue
        for path in candidates:
            try:
                if path.is_file() and path.stat().st_mtime >= since - 2.0:
                    found.append(path)
            except OSError:
                continue
    unique: dict[str, Path] = {}
    for path in found:
        try:
            unique[str(path)] = path
        except Exception:  # noqa: BLE001
            continue
    result = list(unique.values())
    try:
        result.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        pass
    return result


def _parse_maigret(files: list[Path], username: str) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for path in files[:4]:
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            errors.append(f"maigret JSON report unreadable ({path.name}): {type(exc).__name__}: {exc}")
            continue
        if not isinstance(data, dict):
            errors.append(f"maigret JSON report has an unexpected shape ({path.name})")
            continue
        for site, entry in data.items():
            if not isinstance(entry, dict):
                continue
            status_obj = entry.get("status")
            state = ""
            url = ""
            if isinstance(status_obj, dict):
                state = str(status_obj.get("status", ""))
                url = str(status_obj.get("url", "") or "")
            else:
                state = str(status_obj or "")
            if not url:
                url = str(entry.get("url_user") or entry.get("url") or "")
            if state.strip().lower() not in {"claimed", "found"} or not url:
                continue
            try:
                clean = validate_http_url(url, allowed_schemes=("http", "https"))
            except ValueError:
                continue
            key = ("profile", clean)
            if key in seen:
                continue
            seen.add(key)
            site_name = strip_ansi(str(site))[:80]
            findings.append(
                Finding(
                    "profile",
                    clean,
                    "maigret",
                    confidence="medium",
                    detail=f"maigret site {site_name} (username {username})",
                )
            )
            if len(findings) >= MAX_PARSED_FINDINGS:
                return findings, errors
    return findings, errors


def _parse_holehe(files: list[Path], email: str) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for path in files[:3]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
                rows = list(csv.DictReader(handle))
        except (OSError, csv.Error) as exc:
            errors.append(f"holehe CSV unreadable ({path.name}): {type(exc).__name__}: {exc}")
            continue
        parsed_any = False
        for row in rows:
            if str(row.get("exists", "")).strip().lower() not in {"true", "1", "yes"}:
                continue
            domain = str(row.get("domain") or "").strip().lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,253})", domain):
                continue
            site_name = strip_ansi(str(row.get("name") or domain))[:80]
            detail = f"email registered on {site_name} (site root; holehe exists=true)"
            hints: list[str] = []
            for field_name, label in (("emailrecovery", "recovery hint"), ("phoneNumber", "phone hint")):
                value = row.get(field_name)
                if value and str(value).strip().lower() not in {"none", "null"}:
                    hints.append(f"{label}: {strip_ansi(str(value))[:100]}")
            if hints:
                detail += "; " + "; ".join(hints)
            key = ("profile", f"https://{domain}")
            if key in seen:
                continue
            seen.add(key)
            parsed_any = True
            findings.append(
                Finding("profile", f"https://{domain}", "holehe", confidence="medium", detail=detail)
            )
            if len(findings) >= MAX_PARSED_FINDINGS:
                break
        if parsed_any or rows:
            # The newest readable CSV is authoritative; do not merge older runs.
            break
    return findings, errors


def _parse_bbot(files: list[Path], target: str) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    capped = False
    for path in files[:3]:
        try:
            handle = open(path, "r", encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"bbot output unreadable ({path.name}): {type(exc).__name__}: {exc}")
            continue
        with handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(event, dict):
                    continue
                event_type = str(event.get("type", "")).upper()
                data = event.get("data")
                if not isinstance(data, str) or not data.strip():
                    continue
                raw_value = data.strip()
                etype = ""
                clean = ""
                if event_type == "DNS_NAME":
                    try:
                        clean = normalize_domain(raw_value)
                    except ValueError:
                        continue
                    if clean == target:
                        continue
                    etype = "subdomain"
                elif event_type == "IP_ADDRESS":
                    try:
                        parse_ip(raw_value)
                    except ValueError:
                        continue
                    clean = raw_value
                    etype = "ip"
                elif event_type == "URL":
                    try:
                        clean = validate_http_url(raw_value, allowed_schemes=("http", "https"))
                    except ValueError:
                        continue
                    etype = "url"
                elif event_type == "EMAIL_ADDRESS":
                    try:
                        clean = normalize_email(raw_value)
                    except ValueError:
                        continue
                    etype = "email"
                else:
                    continue
                key = (etype, clean)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(etype, clean, "bbot", confidence="medium", detail=f"bbot event {event_type}")
                )
                if len(findings) >= MAX_PARSED_FINDINGS:
                    capped = True
                    break
        if capped:
            break
    return findings, errors


_OUTPUT_TOKEN_SPLIT_RE = re.compile(r"[\s,;\"'()\[\]{}<>]+")
_TEXT_EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _output_domain_tokens(line: str) -> list[str]:
    """Extract normalised domain tokens from one line of tool output."""
    tokens: list[str] = []
    for raw in _OUTPUT_TOKEN_SPLIT_RE.split(line):
        candidate = raw.strip().rstrip(".:")
        if not candidate:
            continue
        try:
            tokens.append(normalize_domain(candidate))
        except ValueError:
            continue
    return tokens


def _is_target_subdomain(clean: str, target: str) -> bool:
    """True when ``clean`` is a strict subdomain of the validated target domain."""
    return clean != target and clean.endswith("." + target)


def _parse_subdomain_output(
    files: list[Path], target: str, source: str
) -> tuple[list[Finding], list[str]]:
    """Parse plain subdomain lines from subfinder/assetfinder/amass artifacts or logs."""
    findings: list[Finding] = []
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for path in files[:3]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{source} output unreadable ({path.name}): {type(exc).__name__}: {exc}")
            continue
        for raw_line in text.splitlines():
            line = strip_ansi(raw_line).strip()
            if not line or line.startswith(("#", "$")):
                continue
            for clean in _output_domain_tokens(line):
                if not _is_target_subdomain(clean, target):
                    continue
                key = ("subdomain", clean)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        "subdomain",
                        clean,
                        source,
                        confidence="medium",
                        detail=f"{source} passive subdomain output",
                    )
                )
                if len(findings) >= MAX_PARSED_FINDINGS:
                    return findings, errors
    return findings, errors


def _parse_sherlock_profiles(files: list[Path], username: str) -> tuple[list[Finding], list[str]]:
    """Parse claimed profile URLs from sherlock's ``--output`` artifact."""
    findings: list[Finding] = []
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for path in files[:3]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"sherlock output unreadable ({path.name}): {type(exc).__name__}: {exc}")
            continue
        for raw_line in text.splitlines():
            line = strip_ansi(raw_line).strip()
            if not line or line.startswith(("#", "$")):
                continue
            for raw_token in line.split():
                token = raw_token.strip("\"'<>[]()")
                if not token.lower().startswith(("http://", "https://")):
                    continue
                try:
                    clean = validate_http_url(token, allowed_schemes=("http", "https"))
                except ValueError:
                    continue
                key = ("profile", clean)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        "profile",
                        clean,
                        "sherlock",
                        confidence="medium",
                        detail=f"sherlock claimed profile for username {username}",
                    )
                )
                if len(findings) >= MAX_PARSED_FINDINGS:
                    return findings, errors
    return findings, errors


def _parse_theharvester_output(files: list[Path], target: str) -> tuple[list[Finding], list[str]]:
    """Parse emails and target subdomains from theHarvester's captured log."""
    findings: list[Finding] = []
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for path in files[:3]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"theHarvester output unreadable ({path.name}): {type(exc).__name__}: {exc}")
            continue
        for raw_line in text.splitlines():
            line = strip_ansi(raw_line).strip()
            if not line or line.startswith(("#", "$")):
                continue
            for raw_email in _TEXT_EMAIL_RE.findall(line):
                try:
                    email = normalize_email(raw_email)
                except ValueError:
                    continue
                key = ("email", email)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        "email",
                        email,
                        "theharvester",
                        confidence="medium",
                        detail="email found in theHarvester output",
                    )
                )
                if len(findings) >= MAX_PARSED_FINDINGS:
                    return findings, errors
            remainder = _TEXT_EMAIL_RE.sub(" ", line)
            for clean in _output_domain_tokens(remainder):
                if not _is_target_subdomain(clean, target):
                    continue
                key = ("subdomain", clean)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        "subdomain",
                        clean,
                        "theharvester",
                        confidence="medium",
                        detail="host found in theHarvester output",
                    )
                )
                if len(findings) >= MAX_PARSED_FINDINGS:
                    return findings, errors
    return findings, errors


def _parse_artifacts(
    tool: str,
    case_path: Path,
    target: str,
    since: float,
) -> tuple[list[Path], list[Finding], list[str]]:
    files = _recent_artifacts(tool, case_path, since)
    if tool == "maigret":
        findings, errors = _parse_maigret(files, target)
    elif tool == "holehe":
        findings, errors = _parse_holehe(files, target)
    elif tool == "bbot":
        findings, errors = _parse_bbot(files, target)
    elif tool in {"subfinder", "assetfinder", "amass"}:
        findings, errors = _parse_subdomain_output(files, target, tool)
    elif tool == "sherlock":
        findings, errors = _parse_sherlock_profiles(files, target)
    elif tool == "theharvester":
        findings, errors = _parse_theharvester_output(files, target)
    else:
        findings, errors = [], []
    return files, findings, errors


# -- execution ------------------------------------------------------------------
def run_external_tool(
    case: Any,
    tool: str,
    target: str,
    *,
    http: Any = None,
    config: Any = None,
    console: Any = None,
    echo: bool = False,
    options: dict[str, Any] | None = None,
    open_browser: bool = False,
) -> ExternalResult:
    """Run one external engine inside ``case`` and return a structured result.

    The case directory must already exist; DB persistence and dossier writing are
    the orchestrator's job. Tool failures are reported in the result rather than
    raised; configuration problems (missing binary, Tor without proxychains) are
    raised before anything runs.
    """
    key = resolve_tool(tool)
    result = ExternalResult(tool=key, target=str(target or ""))
    case_path = Path(str(getattr(case, "path", "")))
    if not str(case_path) or not case_path.is_dir():
        raise ExternalToolError("case directory is not available for external tool execution")
    started_ms = time.perf_counter()
    started = time.time()
    try:
        if key == "spiderfoot":
            info = launch_spiderfoot(
                http=http,
                config=config,
                console=console,
                echo=echo,
                log_path=case_path / "spiderfoot.log",
                open_browser=open_browser,
            )
            _apply_spiderfoot_result(result, info)
            return result
        normalized = validate_target(key, target)
        result.target = normalized
        finding = target_finding(key, normalized)
        if finding is not None:
            result.findings.append(finding)
        cmd = build_command(key, normalized, case_path, options=options)
        cmd = wrap_for_tor(cmd, http, tool=key)
        result.command = cmd
        log_path = case_path / f"{key}.log"
        result.log_path = str(log_path)
        result.section(
            "TOOL",
            [
                f"{ENGINES[key]['label']} target :: {normalized}",
                f"COMMAND :: {shlex.join(cmd)}",
                f"LOG :: {log_path}",
            ],
        )
        interactive = bool(ENGINES[key].get("interactive"))
        try:
            if interactive:
                exit_code = _run_interactive(cmd, cwd=case_path, log_path=log_path, console=console, echo=echo)
            else:
                exit_code = _stream_command(cmd, cwd=case_path, log_path=log_path, console=console, echo=echo)
        except ExternalToolError as exc:
            result.status = "failed"
            result.add_error(str(exc))
            return result
        result.exit_code = exit_code
        if exit_code == 130:
            result.status = "failed"
            result.add_error(f"{key} was interrupted by the operator before completion")
        elif exit_code != 0:
            result.status = "failed"
            result.add_error(f"{key} exited with code {exit_code} (see {log_path.name})")

        artifacts, extracted, parse_errors = _parse_artifacts(key, case_path, normalized, started)
        result.artifacts = [str(path) for path in artifacts]
        existing = {(finding.etype, finding.value) for finding in result.findings}
        for item in extracted:
            marker = (item.etype, item.value)
            if marker in existing:
                continue
            existing.add(marker)
            result.findings.append(item)
        if parse_errors:
            for message in parse_errors:
                result.add_error(message)
            if result.status == "ok":
                result.status = "partial"
        result.section("FINDINGS", [f"{len(result.findings)} finding(s) prepared for the intel DB"])
        if result.artifacts:
            result.section("ARTIFACTS", result.artifacts)
        else:
            result.section("ARTIFACTS", ["none parsed — raw output is kept in the tool log"])
        if exit_code == 0:
            result.section("RESULT", ["completed"])
        elif exit_code != 130:
            result.section("RESULT", [f"tool exited with code {exit_code} — see log"])
        result.raw = {
            "tool": key,
            "exit_code": exit_code,
            "command": cmd,
            "log_path": str(log_path),
            "artifacts": list(result.artifacts),
        }
        return result
    finally:
        result.duration_ms = int((time.perf_counter() - started_ms) * 1000)


def _apply_spiderfoot_result(result: ExternalResult, info: dict[str, Any]) -> None:
    status = str(info.get("status", "failed"))
    result.status = "ok" if status in {"running", "already_running", "starting"} else "failed"
    result.raw = dict(info)
    result.section("TOOL", [f"{ENGINES['spiderfoot']['label']} :: {info.get('url', SPIDERFOOT_URL)}"])
    if info.get("log_path"):
        result.log_path = str(info["log_path"])
        result.section("LOG", [str(info["log_path"])])
    if info.get("message"):
        result.section("RESULT", [str(info["message"])])
    if info.get("error"):
        result.add_error(info["error"])


# -- SpiderFoot server ----------------------------------------------------------
def _port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _open_browser(url: str, console: Any = None) -> bool:
    """Open a local URL when a desktop session is plausible; never blocks headless."""
    if sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        if console is not None:
            _console_line(console, f"Open {url} in your browser (no desktop session detected).")
        return False
    try:
        opened = bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001
        opened = False
    if not opened and console is not None:
        _console_line(console, f"Open {url} in your browser.")
    return opened


def launch_spiderfoot(
    *,
    http: Any = None,
    config: Any = None,
    console: Any = None,
    echo: bool = False,
    log_path: str | Path | None = None,
    open_browser: bool = True,
    wait_seconds: float = 20.0,
) -> dict[str, Any]:
    """Start (or reuse) the local SpiderFoot server.

    Returns a dict with ``status`` (``running``/``already_running``/``starting``/
    ``failed``), ``url``, ``pid``, ``log_path``, ``error`` and ``message``.

    Lifecycle: a server started here runs in its own session (new process
    group) and intentionally keeps running after JIHĀZ exits; the message tells
    the operator which pid to stop. An existing server on 127.0.0.1:5001 is
    reused, never restarted or killed. If our new process exits during startup
    no orphan is left behind; if startup times out while the process is alive it
    is reported as ``starting`` (still running) rather than killed.
    """
    info: dict[str, Any] = {
        "status": "failed",
        "url": SPIDERFOOT_URL,
        "pid": None,
        "already_running": False,
        "error": "",
        "log_path": "",
        "exit_code": None,
        "message": "",
    }
    install = spiderfoot_install()
    if not install["available"]:
        raise ExternalToolError(
            f"SpiderFoot is not installed at {install['dir']} (expected sf.py; set "
            "JIHAZ_SPIDERFOOT_DIR to your checkout). Nothing was installed automatically."
        )
    if _port_open(SPIDERFOOT_HOST, SPIDERFOOT_PORT):
        info["already_running"] = True
        info["status"] = "running"
        info["message"] = (
            f"SpiderFoot is already listening on {SPIDERFOOT_URL}; reusing the existing server "
            "(not restarting it)."
        )
        if open_browser:
            _open_browser(SPIDERFOOT_URL, console)
        return info
    cmd = [install["python"], str(install["script"]), "-l", f"{SPIDERFOOT_HOST}:{SPIDERFOOT_PORT}"]
    if http is not None and getattr(http, "tor_enabled", False):
        cmd = wrap_for_tor(cmd, http, tool="spiderfoot")
    if log_path is None:
        log_dir = Path(config.base_dir) if config is not None else (Path.home() / "osint_cases")
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "spiderfoot.log"
    log_file = Path(log_path)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    info["log_path"] = str(log_file)
    handle = None
    try:
        handle = open(log_file, "a", encoding="utf-8", errors="replace")
        handle.write(f"\n$ {shlex.join(cmd)}  # cwd={install['dir']}\n")
        handle.flush()
        proc = subprocess.Popen(
            cmd,
            cwd=str(install["dir"]),
            stdin=subprocess.DEVNULL,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        info["error"] = f"failed to launch SpiderFoot: {exc}"
        return info
    finally:
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass
    deadline = time.monotonic() + float(max(1.0, wait_seconds))
    try:
        while time.monotonic() < deadline:
            if _port_open(SPIDERFOOT_HOST, SPIDERFOOT_PORT):
                info.update(
                    status="running",
                    pid=proc.pid,
                    message=(
                        f"SpiderFoot is live at {SPIDERFOOT_URL} (pid {proc.pid}). The server keeps "
                        f"running after JIHĀZ exits; stop it with 'kill {proc.pid}'."
                    ),
                )
                if open_browser:
                    _open_browser(SPIDERFOOT_URL, console)
                return info
            returncode = proc.poll()
            if returncode is not None:
                info["exit_code"] = returncode
                info["error"] = (
                    f"SpiderFoot exited during startup with code {returncode}. "
                    f"Log: {log_file}"
                )
                return info
            time.sleep(0.25)
    except KeyboardInterrupt:
        _terminate_process(proc)
        info["status"] = "failed"
        info["error"] = "interrupted while waiting for SpiderFoot to start; the new server process was stopped"
        return info
    info.update(
        status="starting",
        pid=proc.pid,
        message=(
            f"SpiderFoot process is running (pid {proc.pid}) but the web UI is not listening on "
            f"{SPIDERFOOT_URL} yet. Check {log_file}; it may still be starting."
        ),
    )
    return info
