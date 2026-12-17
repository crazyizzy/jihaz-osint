"""Hardened HTTP client with a real Tor kill-switch, retries and rate limiting.

Design rules:
* When Tor is enabled, requests either go through the Tor SOCKS proxy (via
  ``curl --socks5-hostname``) or fail loudly. There is no silent clearnet
  fallback (this was the de-anonymisation leak in v1).
* Tor is only marked active after ``check.torproject.org`` confirms ``IsTor``.
* Every request validates the scheme, caps the response size and applies a
  per-host minimum interval.
"""
from __future__ import annotations

import json
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from .config import Config
from .util import validate_http_url

CHECK_URL = "https://check.torproject.org/api/ip"


class HttpError(Exception):
    """Raised for any transport/HTTP/JSON failure."""

    def __init__(self, message: str, *, url: str = "", status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.message = message
        self.url = url
        self.status = status
        self.retryable = retryable

    def __str__(self) -> str:  # pragma: no cover - trivial
        extra = f" [HTTP {self.status}]" if self.status else ""
        return f"{self.message}{extra}"


class TorUnavailable(HttpError):
    """Raised when Tor mode is requested but cannot be verified/enforced."""


@dataclass
class TorStatus:
    enabled: bool = False
    verified: bool = False
    exit_ip: str = ""
    detail: str = ""


class HttpClient:
    """Small synchronous HTTP client used by every OSINT module."""

    def __init__(self, config: Config, *, tor_enabled: bool | None = None):
        self.config = config
        self._tor = bool(config.tor_enabled if tor_enabled is None else tor_enabled)
        self._tor_verified = False
        self._tor_ip = ""
        self._last_request: dict[str, float] = {}
        self._lock = threading.Lock()
        self._sleep = time.sleep  # overridable in tests

    # -- Tor state -------------------------------------------------------------
    @property
    def tor_enabled(self) -> bool:
        return self._tor

    @property
    def tor_verified(self) -> bool:
        return self._tor_verified

    @property
    def tor_exit_ip(self) -> str:
        return self._tor_ip

    @property
    def tor_status(self) -> TorStatus:
        return TorStatus(
            enabled=self._tor,
            verified=self._tor_verified,
            exit_ip=self._tor_ip,
            detail=self._tor_detail(),
        )

    def _tor_detail(self) -> str:
        if not self._tor:
            return "DIRECT (clearnet)"
        if self._tor_verified:
            return f"TOR VERIFIED ({self._tor_ip or 'exit unknown'})"
        return "TOR ENABLED — NOT VERIFIED (requests still routed via Tor if proxy available)"

    def set_tor(self, enabled: bool, *, verified: bool = False, exit_ip: str = "") -> None:
        self._tor = bool(enabled)
        self._tor_verified = bool(enabled and verified)
        self._tor_ip = exit_ip if enabled else ""

    def tor_port_open(self) -> bool:
        try:
            with socket.create_connection((self.config.tor_host, int(self.config.tor_port)), timeout=1):
                return True
        except OSError:
            return False

    def _tor_curl_cmd(
        self,
        url: str,
        *,
        timeout: float,
        headers: dict[str, str] | None = None,
        method: str = "GET",
        body: bytes | None = None,
    ) -> list[str]:
        curl = shutil.which("curl")
        if not curl:
            raise TorUnavailable(
                "TOR mode is enabled but curl is not installed; refusing to leak traffic to clearnet.",
                url=url,
            )
        cmd = [
            curl,
            "--silent",
            "--show-error",
            "--location",
            "--fail",
            "--max-redirs",
            "5",
            "--max-time",
            str(int(timeout)),
            "--max-filesize",
            str(int(self.config.max_response_bytes)),
            "--socks5-hostname",
            f"{self.config.tor_host}:{int(self.config.tor_port)}",
            "--user-agent",
            self.config.user_agent,
            "-H",
            "Accept: */*",
        ]
        for key, value in (headers or {}).items():
            if "\r" in str(key) or "\n" in str(key) or "\r" in str(value) or "\n" in str(value):
                raise HttpError("invalid header", url=url)
            cmd.extend(["-H", f"{key}: {value}"])
        if method.upper() != "GET":
            cmd.extend(["-X", method.upper()])
        if body is not None:
            cmd.extend(["--data-binary", "@-"])
        cmd.append(url)
        return cmd

    # -- fetchers --------------------------------------------------------------
    def _direct_fetch(
        self,
        url: str,
        *,
        timeout: float,
        headers: dict[str, str],
        method: str = "GET",
        body: bytes | None = None,
    ) -> bytes:
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme validated
                data = resp.read(self.config.max_response_bytes + 1)
                if len(data) > self.config.max_response_bytes:
                    raise HttpError("response exceeds max_response_bytes", url=url)
                return data
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read(400).decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            raise HttpError(
                f"HTTP {exc.code}: {exc.reason}" + (f" — {detail[:200]}" if detail else ""),
                url=url,
                status=exc.code,
                retryable=exc.code in {429, 500, 502, 503, 504},
            ) from exc
        except urllib.error.URLError as exc:
            retryable = isinstance(exc.reason, (socket.timeout, TimeoutError, ConnectionError, OSError))
            raise HttpError(f"request failed: {exc.reason}", url=url, retryable=retryable) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise HttpError("request timed out", url=url, retryable=True) from exc
        except OSError as exc:
            raise HttpError(f"network error: {exc}", url=url, retryable=True) from exc

    def _tor_fetch(
        self,
        url: str,
        *,
        timeout: float,
        headers: dict[str, str],
        method: str = "GET",
        body: bytes | None = None,
    ) -> bytes:
        cmd = self._tor_curl_cmd(url, timeout=timeout, headers=headers, method=method, body=body)
        try:
            proc = subprocess.run(cmd, input=body, capture_output=True, timeout=timeout + 10, check=False)
        except subprocess.TimeoutExpired as exc:
            raise HttpError("curl timed out", url=url, retryable=True) from exc
        except OSError as exc:
            raise TorUnavailable(f"failed to launch curl for Tor: {exc}", url=url) from exc
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()[:300]
            status = None
            if err.startswith("curl: (22)"):
                status = 0
            raise HttpError(
                f"Tor request failed (curl exit {proc.returncode}): {err}",
                url=url,
                status=status,
                retryable=proc.returncode in {7, 28, 35, 52, 56},
            )
        data = proc.stdout or b""
        if len(data) > self.config.max_response_bytes:
            raise HttpError("response exceeds max_response_bytes", url=url)
        return data

    # -- public API ------------------------------------------------------------
    def _prepare_headers(self, extra: dict[str, str] | None) -> dict[str, str]:
        headers = {"User-Agent": self.config.user_agent, "Accept": "*/*"}
        if extra:
            for key, value in extra.items():
                if "\r" in str(key) or "\n" in str(key) or "\r" in str(value) or "\n" in str(value):
                    raise HttpError("invalid header")
                headers[str(key)] = str(value)
        return headers

    def _rate_limit(self, url: str) -> None:
        limit = float(self.config.rate_limit or 0)
        if limit <= 0:
            return
        host = urllib.parse.urlsplit(url).netloc.lower()
        now = time.monotonic()
        with self._lock:
            last = self._last_request.get(host, 0.0)
            wait = limit - (now - last)
            if wait > 0:
                self._last_request[host] = last + limit
                sleep_for = wait
            else:
                self._last_request[host] = now
                sleep_for = 0.0
        if sleep_for > 0:
            self._sleep(sleep_for)

    def _validate_url(self, url: str) -> str:
        schemes = ("http", "https") if self.config.allow_plain_http else ("https",)
        try:
            clean = validate_http_url(url, allowed_schemes=schemes)
        except ValueError as exc:
            if "scheme not allowed" in str(exc) and not self.config.allow_plain_http:
                raise HttpError(
                    f"plain HTTP is disabled (configure allow_plain_http=true to override): {url}",
                    url=url,
                ) from exc
            raise HttpError(f"invalid URL: {exc}", url=url) from exc
        if self._tor and not self.tor_port_open():
            # Fail loudly instead of falling back to clearnet.
            raise TorUnavailable(
                "TOR mode is enabled but the SOCKS port is closed; refusing clearnet request.",
                url=clean,
            )
        return clean

    def request_bytes(
        self,
        url: str,
        *,
        timeout: float | None = None,
        headers: dict[str, str] | None = None,
        method: str = "GET",
        body: bytes | None = None,
    ) -> bytes:
        """Fetch a URL with retries for transient errors, routed per Tor mode."""
        clean = self._validate_url(url)
        prepared = self._prepare_headers(headers)
        timeout_value = float(timeout if timeout is not None else self.config.timeout)
        attempts = max(1, int(self.config.max_retries) + 1)
        last_error: HttpError | None = None
        for attempt in range(attempts):
            self._rate_limit(clean)
            try:
                if self._tor:
                    return self._tor_fetch(clean, timeout=timeout_value, headers=prepared, method=method, body=body)
                return self._direct_fetch(clean, timeout=timeout_value, headers=prepared, method=method, body=body)
            except TorUnavailable:
                raise
            except HttpError as exc:
                last_error = exc
                if not exc.retryable or attempt >= attempts - 1:
                    raise
                self._sleep(min(4.0, 1.0 * (2 ** attempt)))
        raise last_error or HttpError("request failed", url=clean)

    def get_bytes(self, url: str, **kwargs: Any) -> bytes:
        """GET a URL and return raw bytes."""
        return self.request_bytes(url, **kwargs)

    def get(self, url: str, **kwargs: Any) -> str:
        """GET a URL and decode the body as UTF-8 (lossy)."""
        return self.get_bytes(url, **kwargs).decode("utf-8", errors="replace")

    def get_json(self, url: str, **kwargs: Any) -> Any:
        """GET + parse JSON; raises HttpError on invalid JSON."""
        clean = url
        text = self.get(url, **kwargs)
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError) as exc:
            snippet = text[:120].replace("\n", " ").strip()
            raise HttpError(f"invalid JSON (starts with {snippet!r})", url=clean) from exc

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        timeout: float | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        """POST a JSON payload and parse the JSON response."""
        try:
            body = json.dumps(payload).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise HttpError(f"invalid JSON payload: {exc}", url=url) from exc
        merged = {"Content-Type": "application/json", "Accept": "application/json"}
        if headers:
            merged.update(headers)
        text = self.request_bytes(
            url, timeout=timeout, headers=merged, method="POST", body=body
        ).decode("utf-8", errors="replace")
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError) as exc:
            snippet = text[:120].replace("\n", " ").strip()
            raise HttpError(f"invalid JSON (starts with {snippet!r})", url=url) from exc

    # -- Tor operations --------------------------------------------------------
    def check_tor(self) -> tuple[bool, str]:
        """Ask check.torproject.org through the Tor proxy whether IsTor is true.

        Temporarily bypasses the "TOR enabled" gate because this probe itself
        uses the SOCKS proxy directly.
        """
        headers = self._prepare_headers(None)
        timeout = float(max(8.0, min(self.config.timeout, 20.0)))
        data = self._tor_fetch(CHECK_URL, timeout=timeout, headers=headers)
        try:
            info = json.loads(data.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, ValueError) as exc:
            raise HttpError("Tor check returned invalid JSON", url=CHECK_URL) from exc
        if info.get("IsTor") is True:
            return True, str(info.get("IP", "") or "")
        return False, ""

    def start_tor(self, *, start_service: bool = False) -> bool:
        """Enable Tor only after verification.

        Returns True when the exit is confirmed as Tor. Never silently enables
        clearnet fallback.
        """
        if not self.tor_port_open():
            if start_service or self.config.allow_sudo_tor_start:
                run = ["systemctl", "start", "tor"]
                if shutil.which("sudo") and not start_service:
                    run = ["sudo", *run]
                try:
                    subprocess.run(run, check=False, timeout=20, capture_output=True)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                for _ in range(10):
                    if self.tor_port_open():
                        break
                    self._sleep(1.0)
            if not self.tor_port_open():
                self.set_tor(False)
                raise TorUnavailable(
                    f"Tor daemon is not listening on {self.config.tor_host}:{self.config.tor_port}.",
                    url=CHECK_URL,
                )
        verified, exit_ip = self.check_tor()
        if not verified:
            self.set_tor(False)
            raise TorUnavailable("Tor proxy answered but check.torproject.org did not confirm a Tor exit.", url=CHECK_URL)
        self.set_tor(True, verified=True, exit_ip=exit_ip)
        return True

    def stop_tor(self) -> None:
        self.set_tor(False)
