"""Offline tests for jihaz.net: Tor kill-switch, URL policy, retries, rate limit."""
from __future__ import annotations

import io
import json
import unittest
import urllib.error
from unittest import mock

import support  # noqa: F401  (sets sys.path)
from jihaz.config import Config
from jihaz.net import CHECK_URL, HttpClient, HttpError, TorUnavailable


def make_config(**overrides) -> Config:
    config = Config(rate_limit=0, max_retries=0, timeout=1)
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


class _FakeResponse:
    """Minimal urlopen() context-manager response."""

    def __init__(self, data: bytes):
        self.data = data

    def read(self, amount: int = -1) -> bytes:
        return self.data[:amount] if amount and amount > 0 else self.data

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class TorKillSwitchTests(unittest.TestCase):
    def test_tor_mode_without_curl_refuses_and_never_uses_direct(self):
        client = HttpClient(make_config(tor_enabled=True))
        with (
            mock.patch.object(client, "tor_port_open", return_value=True),
            mock.patch("jihaz.net.shutil.which", return_value=None),
            mock.patch.object(client, "_direct_fetch") as direct,
        ):
            with self.assertRaises(TorUnavailable):
                client.get("https://example.com/")
        direct.assert_not_called()

    def test_tor_mode_with_closed_socks_port_refuses_and_never_uses_direct(self):
        client = HttpClient(make_config(tor_enabled=True))
        with (
            mock.patch.object(client, "tor_port_open", return_value=False),
            mock.patch.object(client, "_direct_fetch") as direct,
            mock.patch.object(client, "_tor_fetch") as tor_fetch,
        ):
            with self.assertRaises(TorUnavailable):
                client.get("https://example.com/")
        direct.assert_not_called()
        tor_fetch.assert_not_called()
        self.assertIn("SOCKS port is closed", str(self.exception_message(client)))

    def exception_message(self, client: HttpClient) -> str:
        with (
            mock.patch.object(client, "tor_port_open", return_value=False),
            mock.patch.object(client, "_direct_fetch"),
        ):
            try:
                client.get("https://example.com/")
            except TorUnavailable as exc:
                return str(exc)
        return ""

    def test_tor_request_failure_does_not_fall_back_to_direct(self):
        client = HttpClient(make_config(tor_enabled=True))
        with (
            mock.patch.object(client, "tor_port_open", return_value=True),
            mock.patch.object(client, "_tor_fetch", side_effect=HttpError("tor broke", url="https://example.com/")) as tor_fetch,
            mock.patch.object(client, "_direct_fetch") as direct,
        ):
            with self.assertRaises(HttpError):
                client.get("https://example.com/")
        tor_fetch.assert_called_once()
        direct.assert_not_called()

    def test_tor_retryable_failure_is_retried_only_through_tor(self):
        client = HttpClient(make_config(tor_enabled=True, max_retries=2))
        client._sleep = mock.Mock()
        with (
            mock.patch.object(client, "tor_port_open", return_value=True),
            mock.patch.object(
                client, "_tor_fetch",
                side_effect=[HttpError("temporary", retryable=True), b"ok"],
            ) as tor_fetch,
            mock.patch.object(client, "_direct_fetch") as direct,
        ):
            self.assertEqual(client.get("https://example.com/"), "ok")
        self.assertEqual(tor_fetch.call_count, 2)
        direct.assert_not_called()
        client._sleep.assert_called_once()

    def test_tor_unavailable_is_never_retried(self):
        client = HttpClient(make_config(tor_enabled=True, max_retries=2))
        client._sleep = mock.Mock()
        with (
            mock.patch.object(client, "tor_port_open", return_value=True),
            mock.patch.object(client, "_tor_fetch", side_effect=TorUnavailable("no tor")) as tor_fetch,
            mock.patch.object(client, "_direct_fetch") as direct,
        ):
            with self.assertRaises(TorUnavailable):
                client.get("https://example.com/")
        tor_fetch.assert_called_once()
        direct.assert_not_called()
        client._sleep.assert_not_called()

    def test_plain_http_is_rejected_in_tor_mode_before_any_route(self):
        client = HttpClient(make_config(tor_enabled=True))
        with (
            mock.patch.object(client, "_direct_fetch") as direct,
            mock.patch.object(client, "_tor_fetch") as tor_fetch,
            mock.patch.object(client, "tor_port_open") as port_open,
        ):
            with self.assertRaises(HttpError):
                client.get("http://example.com/")
        direct.assert_not_called()
        tor_fetch.assert_not_called()
        port_open.assert_not_called()


class TorVerificationTests(unittest.TestCase):
    def test_check_tor_requires_istor_true(self):
        client = HttpClient(make_config())
        with mock.patch.object(client, "_tor_fetch", return_value=b'{"IsTor": false, "IP": "1.2.3.4"}'):
            self.assertEqual(client.check_tor(), (False, ""))
        with mock.patch.object(client, "_tor_fetch", return_value=b'{"IsTor": true, "IP": "185.220.101.1"}'):
            self.assertEqual(client.check_tor(), (True, "185.220.101.1"))
        # Anything other than the boolean true is not a Tor confirmation.
        with mock.patch.object(client, "_tor_fetch", return_value=b'{"IsTor": "true", "IP": "1.2.3.4"}'):
            self.assertEqual(client.check_tor(), (False, ""))
        self.assertIn("check.torproject.org", CHECK_URL)

    def test_check_tor_invalid_json_raises(self):
        client = HttpClient(make_config())
        with mock.patch.object(client, "_tor_fetch", return_value=b"<html>nope</html>"):
            with self.assertRaises(HttpError):
                client.check_tor()

    def test_start_tor_refuses_unverified_exit(self):
        client = HttpClient(make_config())
        with (
            mock.patch.object(client, "tor_port_open", return_value=True),
            mock.patch.object(client, "_tor_fetch", return_value=b'{"IsTor": false, "IP": "1.2.3.4"}'),
        ):
            with self.assertRaises(TorUnavailable):
                client.start_tor()
        self.assertFalse(client.tor_enabled)
        self.assertFalse(client.tor_verified)
        # A Tor-enabled client that has not been verified is never shown as verified.
        unverified = HttpClient(make_config(tor_enabled=True))
        self.assertIn("NOT VERIFIED", unverified.tor_status.detail)
        self.assertFalse(unverified.tor_verified)

    def test_start_tor_verifies_then_enables(self):
        client = HttpClient(make_config())
        with (
            mock.patch.object(client, "tor_port_open", return_value=True),
            mock.patch.object(client, "_tor_fetch", return_value=b'{"IsTor": true, "IP": "185.220.101.1"}'),
        ):
            self.assertTrue(client.start_tor())
        self.assertTrue(client.tor_enabled)
        self.assertTrue(client.tor_verified)
        self.assertEqual(client.tor_exit_ip, "185.220.101.1")
        self.assertIn("TOR VERIFIED", client.tor_status.detail)
        client.stop_tor()
        self.assertFalse(client.tor_enabled)
        self.assertFalse(client.tor_verified)

    def test_start_tor_with_closed_port_does_not_run_sudo_or_systemctl(self):
        client = HttpClient(make_config(allow_sudo_tor_start=False))
        with (
            mock.patch.object(client, "tor_port_open", return_value=False),
            mock.patch("jihaz.net.subprocess.run") as run,
            mock.patch.object(client, "_tor_fetch") as tor_fetch,
        ):
            with self.assertRaises(TorUnavailable):
                client.start_tor()
        run.assert_not_called()
        tor_fetch.assert_not_called()
        self.assertFalse(client.tor_enabled)

    def test_start_tor_service_attempt_is_bounded_and_still_fails_closed(self):
        client = HttpClient(make_config(allow_sudo_tor_start=True))
        client._sleep = mock.Mock()
        with (
            mock.patch.object(client, "tor_port_open", return_value=False),
            mock.patch("jihaz.net.subprocess.run") as run,
            mock.patch("jihaz.net.shutil.which", return_value="/usr/bin/sudo"),
            mock.patch.object(client, "_tor_fetch") as tor_fetch,
        ):
            with self.assertRaises(TorUnavailable):
                client.start_tor()
        run.assert_called_once()
        tor_fetch.assert_not_called()
        # 10 bounded polls between port checks, then failure; no tor state enabled.
        self.assertFalse(client.tor_enabled)
        self.assertEqual(client._sleep.call_count, 10)

    def test_tor_curl_command_escapes_and_rejects_header_injection(self):
        client = HttpClient(make_config())
        base = dict(timeout=5, headers=None, method="GET", body=None)
        with mock.patch("jihaz.net.shutil.which", return_value="/usr/bin/curl"):
            cmd = client._tor_curl_cmd("https://example.com/", **base)
            self.assertIn("--socks5-hostname", cmd)
            self.assertIn("127.0.0.1:9050", cmd)
            self.assertEqual(cmd[-1], "https://example.com/")
            post = client._tor_curl_cmd("https://example.com/", timeout=5, headers=None, method="POST", body=b"{}")
            self.assertIn("-X", post)
            self.assertIn("POST", post)
            self.assertIn("--data-binary", post)
            with self.assertRaises(HttpError):
                client._tor_curl_cmd(
                    "https://example.com/", timeout=5, headers={"X-Test": "ok\r\nEvil: 1"},
                )

    def test_tor_fetch_curl_failures_raise_http_error(self):
        client = HttpClient(make_config())
        completed = mock.Mock(returncode=7, stdout=b"", stderr=b"curl: (7) Failed to connect")
        with (
            mock.patch("jihaz.net.shutil.which", return_value="/usr/bin/curl"),
            mock.patch("jihaz.net.subprocess.run", return_value=completed),
        ):
            with self.assertRaises(HttpError) as ctx:
                client._tor_fetch("https://example.com/", timeout=5, headers={})
        self.assertTrue(ctx.exception.retryable)
        self.assertIn("curl exit 7", str(ctx.exception))

    def test_tor_fetch_response_size_cap(self):
        client = HttpClient(make_config(max_response_bytes=5))
        completed = mock.Mock(returncode=0, stdout=b"123456", stderr=b"")
        with (
            mock.patch("jihaz.net.shutil.which", return_value="/usr/bin/curl"),
            mock.patch("jihaz.net.subprocess.run", return_value=completed),
        ):
            with self.assertRaises(HttpError) as ctx:
                client._tor_fetch("https://example.com/", timeout=5, headers={})
        self.assertIn("max_response_bytes", str(ctx.exception))


class UrlPolicyAndDirectFetchTests(unittest.TestCase):
    def test_plain_http_rejected_by_default(self):
        client = HttpClient(make_config())
        with mock.patch.object(client, "_direct_fetch") as direct:
            with self.assertRaises(HttpError) as ctx:
                client.get("http://example.com/")
        direct.assert_not_called()
        self.assertIn("plain HTTP is disabled", str(ctx.exception))

    def test_plain_http_allowed_when_configured(self):
        client = HttpClient(make_config(allow_plain_http=True))
        with mock.patch.object(client, "_direct_fetch", return_value=b"ok") as direct:
            self.assertEqual(client.get("http://example.com"), "ok")
        direct.assert_called_once()
        self.assertEqual(direct.call_args.args[0], "http://example.com/")

    def test_non_http_scheme_rejected(self):
        client = HttpClient(make_config(allow_plain_http=True))
        with mock.patch.object(client, "_direct_fetch") as direct:
            for url in ("ftp://example.com/", "file:///etc/passwd", "javascript:alert(1)"):
                with self.subTest(url=url), self.assertRaises(HttpError):
                    client.get(url)
        direct.assert_not_called()

    def test_get_get_bytes_and_get_json(self):
        client = HttpClient(make_config())
        with mock.patch.object(
            client, "_direct_fetch",
            side_effect=[b"hello", b"\xff\x00", b'{"a": [1, 2], "b": true}'],
        ) as direct:
            self.assertEqual(client.get("https://example.com/"), "hello")
            self.assertEqual(client.get_bytes("https://example.com/raw"), b"\xff\x00")
            self.assertEqual(client.get_json("https://example.com/api"), {"a": [1, 2], "b": True})
        self.assertEqual(direct.call_count, 3)
        headers = direct.call_args_list[0].kwargs["headers"]
        self.assertIn("User-Agent", headers)
        self.assertIn("Accept", headers)

    def test_get_json_invalid_json_raises_http_error(self):
        client = HttpClient(make_config())
        with mock.patch.object(client, "_direct_fetch", return_value=b"<html>not json</html>"):
            with self.assertRaises(HttpError) as ctx:
                client.get_json("https://example.com/api")
        self.assertIn("invalid JSON", str(ctx.exception))

    def test_post_json_sends_body_and_content_type(self):
        client = HttpClient(make_config())
        payload = {"usernames": ["alice"], "excludeBannedUsers": False}
        with mock.patch.object(client, "_direct_fetch", return_value=b'{"ok": true}') as direct:
            result = client.post_json("https://example.com/api", payload)
        self.assertEqual(result, {"ok": True})
        direct.assert_called_once()
        call = direct.call_args
        self.assertEqual(call.kwargs["method"], "POST")
        self.assertEqual(json.loads(call.kwargs["body"].decode("utf-8")), payload)
        self.assertEqual(call.kwargs["headers"]["Content-Type"], "application/json")
        self.assertEqual(call.kwargs["headers"]["Accept"], "application/json")

    def test_post_json_invalid_response_and_payload(self):
        client = HttpClient(make_config())
        with mock.patch.object(client, "_direct_fetch", return_value=b"not-json"):
            with self.assertRaises(HttpError):
                client.post_json("https://example.com/api", {"a": 1})
        with mock.patch.object(client, "_direct_fetch") as direct:
            with self.assertRaises(HttpError):
                client.post_json("https://example.com/api", {"bad": object()})
        direct.assert_not_called()

    def test_header_injection_rejected(self):
        client = HttpClient(make_config())
        with mock.patch.object(client, "_direct_fetch") as direct:
            with self.assertRaises(HttpError):
                client.get("https://example.com/", headers={"X-Test": "ok\r\nEvil: 1"})
        direct.assert_not_called()

    def test_direct_http_error_status_and_retryability(self):
        client = HttpClient(make_config())
        error_404 = urllib.error.HTTPError("https://example.com/", 404, "Not Found", {}, io.BytesIO(b"nope"))
        with mock.patch("jihaz.net.urllib.request.urlopen", side_effect=error_404):
            with self.assertRaises(HttpError) as ctx:
                client._direct_fetch("https://example.com/", timeout=1, headers={})
        self.assertEqual(ctx.exception.status, 404)
        self.assertFalse(ctx.exception.retryable)
        error_503 = urllib.error.HTTPError("https://example.com/", 503, "Service Unavailable", {}, io.BytesIO(b"busy"))
        with mock.patch("jihaz.net.urllib.request.urlopen", side_effect=error_503):
            with self.assertRaises(HttpError) as ctx:
                client._direct_fetch("https://example.com/", timeout=1, headers={})
        self.assertEqual(ctx.exception.status, 503)
        self.assertTrue(ctx.exception.retryable)

    def test_direct_network_error_is_retryable_http_error(self):
        client = HttpClient(make_config())
        with mock.patch(
            "jihaz.net.urllib.request.urlopen",
            side_effect=urllib.error.URLError(ConnectionRefusedError("refused")),
        ):
            with self.assertRaises(HttpError) as ctx:
                client._direct_fetch("https://example.com/", timeout=1, headers={})
        self.assertTrue(ctx.exception.retryable)

    def test_direct_response_too_large(self):
        client = HttpClient(make_config(max_response_bytes=5))
        with mock.patch("jihaz.net.urllib.request.urlopen", return_value=_FakeResponse(b"123456")):
            with self.assertRaises(HttpError) as ctx:
                client.get("https://example.com/")
        self.assertIn("max_response_bytes", str(ctx.exception))

    def test_direct_response_within_limit(self):
        client = HttpClient(make_config(max_response_bytes=5))
        with mock.patch("jihaz.net.urllib.request.urlopen", return_value=_FakeResponse(b"12345")):
            self.assertEqual(client.get("https://example.com/"), "12345")


class RetryAndRateLimitTests(unittest.TestCase):
    def test_retryable_errors_retried_with_backoff_and_no_real_sleep(self):
        client = HttpClient(make_config(max_retries=2))
        client._sleep = mock.Mock()
        with mock.patch.object(
            client, "_direct_fetch",
            side_effect=[
                HttpError("temporary 1", retryable=True),
                HttpError("temporary 2", retryable=True),
                b"ok",
            ],
        ) as direct:
            self.assertEqual(client.get("https://example.com/"), "ok")
        self.assertEqual(direct.call_count, 3)
        self.assertEqual([call.args[0] for call in client._sleep.call_args_list], [1.0, 2.0])

    def test_non_retryable_error_not_retried(self):
        client = HttpClient(make_config(max_retries=3))
        client._sleep = mock.Mock()
        with mock.patch.object(
            client, "_direct_fetch", side_effect=HttpError("bad", retryable=False)
        ) as direct:
            with self.assertRaises(HttpError):
                client.get("https://example.com/")
        direct.assert_called_once()
        client._sleep.assert_not_called()

    def test_retry_exhaustion_raises_last_error(self):
        client = HttpClient(make_config(max_retries=2))
        client._sleep = mock.Mock()
        with mock.patch.object(
            client, "_direct_fetch", side_effect=HttpError("still down", retryable=True)
        ) as direct:
            with self.assertRaises(HttpError):
                client.get("https://example.com/")
        self.assertEqual(direct.call_count, 3)
        self.assertEqual(client._sleep.call_count, 2)

    def test_rate_limit_uses_injected_sleep(self):
        client = HttpClient(make_config(rate_limit=5))
        client._sleep = mock.Mock()
        with mock.patch.object(client, "_direct_fetch", return_value=b"ok"):
            client.get("https://example.com/a")
            self.assertEqual(client._sleep.call_count, 0)
            client.get("https://example.com/b")
        self.assertEqual(client._sleep.call_count, 1)
        self.assertGreater(client._sleep.call_args.args[0], 0)
        # A different host has its own bucket and must not sleep.
        client._sleep.reset_mock()
        with mock.patch.object(client, "_direct_fetch", return_value=b"ok"):
            client.get("https://other.example/a")
        client._sleep.assert_not_called()

    def test_rate_limit_zero_never_sleeps(self):
        client = HttpClient(make_config(rate_limit=0))
        client._sleep = mock.Mock()
        with mock.patch.object(client, "_direct_fetch", return_value=b"ok"):
            for _ in range(3):
                client.get("https://example.com/")
        client._sleep.assert_not_called()

    def test_rate_limit_applies_between_retry_attempts(self):
        client = HttpClient(make_config(rate_limit=1, max_retries=1))
        client._sleep = mock.Mock()
        with mock.patch.object(
            client, "_direct_fetch",
            side_effect=[HttpError("temporary", retryable=True), b"ok"],
        ):
            client.get("https://example.com/")
        # One retry backoff of 1.0s plus one rate-limit wait for the second attempt.
        self.assertGreaterEqual(client._sleep.call_count, 2)


if __name__ == "__main__":
    unittest.main()
