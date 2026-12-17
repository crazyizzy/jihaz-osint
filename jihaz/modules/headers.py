"""EMAIL HEADER module: offline header forensics for raw headers or .eml files.

The target may be an existing file path, pasted header text, or the
``raw_headers`` / ``path`` options. No network access is performed. Received
hops are unfolded, parsed and presented in chronological order (HOP 1 is the
oldest hop, i.e. the bottom-most Received header). IP literals are validated
with :func:`jihaz.util.parse_ip` and filtered with :func:`jihaz.util.is_public_ip`,
so private/CGNAT/loopback/link-local/reserved addresses are never logged as
entities.
"""
from __future__ import annotations

import re
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from .. import util
from .base import ModuleContext, ModuleResult, OSINTModule

MAX_INPUT_BYTES = 1_000_000
MAX_INPUT_CHARS = 1_000_000

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:.])"
)
_IPV6_PREFIX_RE = re.compile(r"\[\s*IPv6:\s*([^\]]+)\]", re.I)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})(?![A-Za-z0-9\-])"
)
_HEADER_NAME_RE = re.compile(r"^[!-9;-~]+$")
_AUTH_METHOD_RE = re.compile(
    r"(?:^|;)\s*(spf|dkim|dmarc|compauth|arc|bimi|iprev|auth)\s*=\s*([A-Za-z]+)([^;]*)", re.I
)
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_CONTROL_EXCEPT_WS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_SPF_RESULTS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}

ADDRESS_HEADERS = frozenset({
    "from", "to", "cc", "bcc", "reply-to", "sender", "return-path", "delivered-to",
    "x-original-to", "x-envelope-to", "x-envelope-from", "envelope-from", "errors-to",
    "resent-from", "resent-to", "resent-cc", "resent-sender", "x-original-from", "mail-from",
})
IP_HEADERS = (
    "x-originating-ip", "x-forwarded-for", "x-real-ip", "x-client-ip", "x-sender-ip",
    "x-source-ip", "x-remote-ip", "x-remote-addr", "cf-connecting-ip", "true-client-ip",
    "forwarded", "x-forwarded", "x-cluster-client-ip", "client-ip", "x-ip",
)
MAILER_HEADERS = ("x-mailer", "user-agent", "x-mailer-name", "x-newsreader", "x-generator")
AUTH_HEADERS = ("authentication-results", "arc-authentication-results", "received-spf")
ROUTING_HEADERS = (
    "from", "to", "cc", "bcc", "reply-to", "return-path", "sender", "delivered-to",
    "x-original-to", "x-envelope-from", "x-envelope-to", "envelope-from", "errors-to",
    "subject", "date", "message-id", "in-reply-to", "references", "list-id", "organization",
    "mime-version", "content-type",
)


# -- pure parsing helpers -----------------------------------------------------
def split_header_body(raw: str) -> tuple[str, str]:
    """Split a message into (header block, body) at the first blank line."""
    text = str(raw or "").replace("\r\n", "\n").replace("\r", "\n")
    if "\n\n" in text:
        head, body = text.split("\n\n", 1)
        return head, body
    return text, ""


def unfold_headers(text: str) -> str:
    """Unfold folded header lines (CRLF/LF followed by WSP becomes one space)."""
    normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"\n[ \t]+", " ", normalized)


def sanitize_header_text(text: str) -> str:
    """Remove ANSI escapes/control chars but preserve TAB, LF and CR line structure."""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(text or ""))
    return _CONTROL_EXCEPT_WS_RE.sub("", cleaned)


def parse_header_lines(header_block: str) -> list[tuple[str, str]]:
    """Parse an unfolded header block into ordered (name, value) pairs."""
    unfolded = unfold_headers(header_block)
    headers: list[tuple[str, str]] = []
    for line in unfolded.split("\n"):
        if not line.strip() or ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        if not name or not _HEADER_NAME_RE.fullmatch(name):
            continue
        headers.append((name, util.strip_ansi(value).strip()))
    return headers


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    """Return all values for a header name (case-insensitive)."""
    target = name.lower()
    return [value for key, value in headers if key.lower() == target]


def header_first(headers: list[tuple[str, str]], name: str) -> str:
    """Return the first value for a header name, or ''."""
    values = header_values(headers, name)
    return values[0] if values else ""


def extract_ips(text: str) -> list[str]:
    """Extract valid IPv4/IPv6 literals from text, in textual order (deduplicated)."""
    raw = _IPV6_PREFIX_RE.sub(r"[\1]", str(text or ""))
    matches: list[tuple[int, str]] = []
    for regex in (_IPV4_RE, _IPV6_RE):
        for match in regex.finditer(raw):
            try:
                ip = util.parse_ip(match.group(0))
            except ValueError:
                continue
            matches.append((match.start(), str(ip)))
    ordered: list[str] = []
    for _, value in sorted(matches, key=lambda item: item[0]):
        if value not in ordered:
            ordered.append(value)
    return ordered


def parse_received(value: str, index: int = 0) -> dict[str, Any]:
    """Parse a previously unfolded Received header value into hop fields."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()

    def field(pattern: str) -> str:
        match = re.search(pattern, text, re.I)
        return match.group(1).strip() if match else ""

    def host_text(raw: str) -> str:
        cleaned = raw.strip().strip("[]")
        return cleaned[5:] if cleaned.lower().startswith("ipv6:") else cleaned

    from_host = host_text(field(r"\bfrom\s+([^\s;]+)"))
    by_host = host_text(field(r"\bby\s+([^\s;]+)"))
    protocol = field(r"\bwith\s+([A-Za-z0-9][A-Za-z0-9._+\-]*)")
    helo = host_text(field(r"\b(?:e?helo)=([^\s;)]+)"))
    date = text.rsplit(";", 1)[1].strip() if ";" in text else ""
    ips = extract_ips(text)
    return {
        "index": index,
        "from": from_host,
        "by": by_host,
        "with": protocol,
        "helo": helo,
        "date": date,
        "ips": ips,
        "public_ips": [ip for ip in ips if util.is_public_ip(ip)],
        "raw": text,
    }


def parse_auth_results(value: str) -> list[dict[str, str]]:
    """Extract method=result clauses from an Authentication-Results value."""
    text = str(value or "").strip()
    parsed: list[dict[str, str]] = []
    for match in _AUTH_METHOD_RE.finditer(text):
        detail = re.sub(r"\s+", " ", match.group(3)).strip()
        parsed.append({
            "method": match.group(1).lower(),
            "result": match.group(2).lower(),
            "detail": util.truncate(detail, 240),
        })
    return parsed


def parse_received_spf(value: str) -> dict[str, str]:
    """Parse a Received-SPF header into its result and envelope fields."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    head = text.split(None, 1)[0].lower() if text else ""

    def field(pattern: str) -> str:
        match = re.search(pattern, text, re.I)
        return match.group(1).strip() if match else ""

    return {
        "result": head if head in _SPF_RESULTS else "",
        "client_ip": field(r"client-ip=([^\s;]+)").strip("[]"),
        "helo": field(r"\bhelo=([^\s;]+)"),
        "envelope_from": field(r"envelope-from=([^\s;]+)").strip("<>"),
        "detail": text,
    }


def extract_emails(value: str) -> list[str]:
    """Extract valid, normalized email addresses from a header value."""
    found: list[str] = []
    for match in _EMAIL_RE.finditer(str(value or "")):
        try:
            email = util.normalize_email(match.group(1))
        except ValueError:
            continue
        if email not in found:
            found.append(email)
    return found


def parse_date_header(value: str) -> str:
    """Return an ISO-8601 UTC timestamp for an RFC 5322 Date value, or ''."""
    text = str(value or "").strip()
    if not text or len(text) > 200:
        return ""
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return ""
    if parsed is None:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_message_id(value: str) -> str:
    """Extract the Message-ID token (preferring the angle-bracket form)."""
    text = str(value or "").strip()
    if not text:
        return ""
    match = re.search(r"<([^<>\s]+)>", text)
    token = match.group(1) if match else text.split()[0]
    return util.truncate(token.strip().strip("<>"), 300)


def message_id_domain(message_id: str) -> str:
    """Return the domain part of a Message-ID, if present."""
    if "@" not in message_id:
        return ""
    return message_id.rsplit("@", 1)[1].strip("<>").lower()


def looks_like_ip_header(name: str) -> bool:
    """True for header names that conventionally carry IP addresses."""
    lowered = str(name or "").lower()
    return (
        lowered in IP_HEADERS
        or lowered in AUTH_HEADERS
        or lowered.startswith("x-forwarded")
        or lowered.endswith(("-ip", "-ipv6", "-addr", "-address"))
    )


def read_text_file(path: Path, max_bytes: int = MAX_INPUT_BYTES) -> tuple[str, bool]:
    """Read at most ``max_bytes`` of a local text file; return (text, truncated)."""
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    text = data[:max_bytes].decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n"), truncated


def looks_like_path(text: str) -> bool:
    """Heuristic: does this single-line target look like a filesystem path?"""
    candidate = str(text or "").strip().strip("\"'")
    if not candidate or "\n" in candidate:
        return False
    if candidate.startswith(("~", "/", "./", "../")):
        return True
    if candidate.lower().endswith((".eml", ".msg", ".txt", ".header", ".headers")):
        return True
    return "/" in candidate or "\\" in candidate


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


class HeadersModule(OSINTModule):
    """Offline forensics for pasted email headers or .eml/.txt files."""

    key = "headers"
    name = "EMAIL HEADER FORENSICS"
    description = (
        "Offline parsing of raw email headers or .eml files: chronological Received hops, "
        "auth results, Message-ID/mailer, public IPs and email addresses"
    )
    category = "identity"
    target_label = "EMAIL HEADER TEXT OR .EML PATH"
    order = 30
    option_help = {
        "raw_headers": "raw email header text supplied directly (takes precedence over target/path)",
        "path": "path to an .eml/.txt header file (used when raw_headers is not supplied)",
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Parse the supplied headers and return structured forensic findings."""
        opts = options if isinstance(options, dict) else {}
        display = self._display_target(target, opts)
        res = self.result(display)
        try:
            text, label, truncated = self._load(target, opts)
        except (OSError, ValueError) as exc:
            return res.fail(str(exc))
        header_block, body = split_header_body(text)
        headers = parse_header_lines(header_block)
        if not headers:
            return res.fail(
                "no valid email header fields found (expected lines such as 'From: ...' or 'Received: ...')"
            )
        res.target = display
        res.title = f"{self.name}: {display}"

        received_values = header_values(headers, "received")
        hops = [parse_received(value, index) for index, value in enumerate(reversed(received_values), start=1)]
        emails, email_contexts = self._collect_emails(headers)
        ip_contexts = self._collect_ips(headers, hops)
        public_ips = [ip for ip in ip_contexts if util.is_public_ip(ip)]
        non_public_ips = [ip for ip in ip_contexts if not util.is_public_ip(ip)]

        message_id = parse_message_id(header_first(headers, "message-id"))
        date_raw = header_first(headers, "date")
        date_utc = parse_date_header(date_raw)
        mailers = [value for name in MAILER_HEADERS for value in header_values(headers, name)]
        from_value = header_first(headers, "from")
        subject = header_first(headers, "subject")
        return_path = header_first(headers, "return-path")
        auth_lines, auth_summary, auth_methods = self._auth(headers)

        seen: set[tuple[str, str, str]] = set()
        artifact = message_id if message_id else f"{label} (no Message-ID)"
        _add_finding(
            res, seen, "email_header", artifact, "email-header",
            confidence="high",
            detail=(
                f"source={label}; headers={len(headers)}; received_hops={len(hops)}; "
                f"public_ips={len(public_ips)}; emails={len(emails)}"
                + ("" if message_id else "; Message-ID not present")
            ),
        )
        for ip in public_ips:
            etype = "ipv6" if ":" in ip else "ip"
            _add_finding(
                res, seen, etype, ip, "email-header",
                confidence="high", detail="context: " + "; ".join(ip_contexts[ip][:6]),
            )
        for email in emails:
            contexts = email_contexts[email]
            confidence = "high" if any(c.lower() in ADDRESS_HEADERS for c in contexts) else "medium"
            _add_finding(
                res, seen, "email", email, "email-header",
                confidence=confidence, detail="headers: " + ", ".join(contexts[:6]),
            )

        sections: dict[str, list[str]] = {}
        input_lines = [
            f"Source: {label}",
            f"Characters analyzed: {len(text)}",
            f"Header fields parsed: {len(headers)}",
            f"Received headers in file (newest-first order): {len(received_values)}",
            f"Message body: {'ignored (' + str(len(body)) + ' chars)' if body else 'none'}",
        ]
        if truncated:
            input_lines.append(
                f"NOTE: input exceeded {MAX_INPUT_BYTES} bytes and was truncated; the header block is at "
                "the start of a message, so the header fields above should still be complete."
            )
        sections["INPUT"] = input_lines

        summary = [
            f"From: {util.truncate(from_value, 200) or '(none)'}",
            f"Subject: {util.truncate(subject, 200) or '(none)'}",
            f"Date: {util.truncate(date_raw, 120) or '(none)'}"
            + (f" -> parsed UTC: {date_utc}" if date_utc else ""),
            f"Message-ID: {message_id or '(none)'}",
            f"Return-Path: {util.truncate(return_path, 200) or '(none)'}",
            f"Mailer: {util.truncate(', '.join(mailers), 160) if mailers else '(none)'}",
            f"Received hops: {len(hops)} (chronological order in the hops section)",
            f"Public IPs: {len(public_ips)}" + (f" — {', '.join(public_ips[:8])}" if public_ips else ""),
            f"Email addresses: {len(emails)}",
            "Authentication results: " + ("; ".join(auth_summary) if auth_summary else "none found in headers"),
        ]
        sections["SUMMARY"] = summary

        hop_lines = [
            "Hop order is chronological: HOP 1 is the earliest hop (bottom-most Received header in the file); "
            "the newest hop is last."
        ]
        if hops:
            for hop in hops:
                parts = [f"from {hop['from'] or '?'}"]
                if hop["helo"]:
                    parts.append(f"helo={hop['helo']}")
                parts.append(f"by {hop['by'] or '?'}")
                if hop["with"]:
                    parts.append(f"with {hop['with']}")
                line = f"HOP {hop['index']}: " + " ".join(parts)
                if hop["ips"]:
                    marks = [
                        f"{ip} ({'public' if util.is_public_ip(ip) else 'internal'})" for ip in hop["ips"]
                    ]
                    line += " | IPs: " + ", ".join(marks)
                if hop["date"]:
                    line += f" | date: {util.truncate(hop['date'], 120)}"
                hop_lines.append(line)
                hop_lines.append(f"  raw: {util.truncate(hop['raw'], 400)}")
        else:
            hop_lines.append("No Received headers found; routing hops cannot be reconstructed.")
        sections["RECEIVED HOPS (CHRONOLOGICAL)"] = hop_lines

        sections["AUTHENTICATION RESULTS"] = auth_lines or [
            "No Authentication-Results, ARC-Authentication-Results or Received-SPF headers found.",
        ]

        identity_lines: list[str] = [
            f"{name}: {util.truncate(value, 400)}"
            for name, value in headers
            if name.lower() in ROUTING_HEADERS or name.lower() in MAILER_HEADERS
        ]
        sections["IDENTITY & ROUTING HEADERS"] = identity_lines or [
            "No common identity or routing headers found.",
        ]

        sections["PUBLIC IP ADDRESSES"] = [
            f"{ip} — context: {', '.join(ip_contexts[ip][:8])}" for ip in public_ips
        ] or ["No public IP addresses found in the analyzed headers."]
        sections["INTERNAL / NON-PUBLIC IP ADDRESSES (NOT LOGGED)"] = [
            f"{ip} — context: {', '.join(ip_contexts[ip][:8])} "
            "(private/CGNAT/loopback/link-local/reserved; not emitted as findings)"
            for ip in non_public_ips
        ] or ["None observed."]
        sections["EMAIL ADDRESSES"] = [
            f"{email} — headers: {', '.join(email_contexts[email][:8])}" for email in emails
        ] or ["No email addresses found."]

        notes: list[str] = []
        if not received_values:
            notes.append("No Received headers found; the delivery path is unknown.")
        if not auth_summary:
            notes.append(
                "No SPF/DKIM/DMARC result headers are present; outcomes cannot be determined from these headers alone."
            )
        if header_values(headers, "dkim-signature") and "dkim" not in auth_methods:
            notes.append(
                "DKIM-Signature header present, but no dkim= result is visible in authentication headers."
            )
        from_emails = extract_emails(from_value)
        return_emails = extract_emails(return_path)
        if from_emails and return_emails:
            from_domain = from_emails[0].rsplit("@", 1)[1]
            return_domain = return_emails[0].rsplit("@", 1)[1]
            if from_domain != return_domain:
                notes.append(
                    f"From domain ({from_domain}) differs from Return-Path domain ({return_domain}); "
                    "common with mailing lists and ESP relaying, not inherently suspicious."
                )
        if not message_id:
            notes.append("No Message-ID header found.")
        mid_domain = message_id_domain(message_id)
        if mid_domain and from_emails and mid_domain != from_emails[0].rsplit("@", 1)[1]:
            notes.append(
                f"Message-ID domain ({mid_domain}) differs from the From domain "
                f"({from_emails[0].rsplit('@', 1)[1]}); this may be normal for relayed or ESP-sent mail."
            )
        if non_public_ips:
            notes.append("Non-public addresses are shown for context only and were not logged as entities.")
        notes.append(
            "Header fields can be forged; treat Received hops, auth results and addresses as evidence "
            "to corroborate, not as proof of origin."
        )
        sections["NOTES"] = notes

        for name, lines in sections.items():
            res.add_section(name, lines)
        res.raw = {
            "source": label,
            "header_count": len(headers),
            "received_hops": [{k: v for k, v in hop.items() if k != "raw"} for hop in hops],
            "message_id": message_id,
            "date": date_raw,
            "date_utc": date_utc,
            "mailers": mailers,
            "emails": emails,
            "public_ips": public_ips,
            "non_public_ips": non_public_ips,
            "auth_results": auth_summary,
        }
        return res

    # -- input handling -------------------------------------------------------
    def _display_target(self, target: str, options: dict[str, Any]) -> str:
        """Return a short, single-line label for the result target/title."""
        raw = options.get("raw_headers")
        if raw is not None and str(raw).strip():
            return "email headers (raw_headers option)"
        path_opt = options.get("path")
        if path_opt is not None and str(path_opt).strip():
            return util.truncate(util.strip_ansi(str(path_opt).strip()), 160)
        text = "" if target is None else str(target)
        stripped = text.strip()
        if not stripped:
            return "email headers"
        if "\n" in text or "\r" in text:
            return "email headers (pasted text)"
        candidate = util.strip_ansi(stripped).strip("\"'")
        try:
            if Path(candidate).expanduser().is_file():
                return util.truncate(candidate, 160)
        except (OSError, ValueError):
            pass
        if ":" in candidate:
            return "email headers (pasted text)"
        return util.truncate(candidate, 160) or "email headers"

    def _load(self, target: str, options: dict[str, Any]) -> tuple[str, str, bool]:
        """Load header text from options/target; return (text, label, truncated)."""
        raw = options.get("raw_headers")
        if raw is not None and str(raw).strip():
            text = sanitize_header_text(str(raw).replace("\r\n", "\n").replace("\r", "\n"))
            truncated = len(text) > MAX_INPUT_CHARS
            return text[:MAX_INPUT_CHARS], "options.raw_headers", truncated
        path_opt = options.get("path")
        if path_opt is not None and str(path_opt).strip():
            return self._load_path(util.strip_ansi(str(path_opt).strip()).strip("\"'"))
        text = "" if target is None else str(target)
        if not text.strip():
            raise ValueError("no email header text or .eml path provided")
        if "\n" in text or "\r" in text:
            normalized = sanitize_header_text(text.replace("\r\n", "\n").replace("\r", "\n"))
            truncated = len(normalized) > MAX_INPUT_CHARS
            return normalized[:MAX_INPUT_CHARS], "raw header text", truncated
        candidate = sanitize_header_text(text).strip().strip("\"'")
        try:
            path = Path(candidate).expanduser()
            is_file = path.is_file()
        except (OSError, ValueError):
            is_file = False
        if is_file:
            return self._load_path(candidate)
        if ":" in candidate:
            return candidate, "raw header text", False
        if looks_like_path(candidate):
            raise FileNotFoundError(f"header file not found: {candidate}")
        raise ValueError(
            "target is neither an existing file nor recognizable email headers "
            "(provide a path, pasted headers, or the raw_headers/path option)"
        )

    def _load_path(self, candidate: str) -> tuple[str, str, bool]:
        """Read a header file from disk, raising FileNotFoundError when missing."""
        path = Path(candidate).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"header file not found: {candidate}")
        text, truncated = read_text_file(path)
        return text, util.strip_ansi(path.name or candidate), truncated

    # -- extraction -----------------------------------------------------------
    def _collect_emails(self, headers: list[tuple[str, str]]) -> tuple[list[str], dict[str, list[str]]]:
        """Collect emails from address headers and envelope/auth-result headers."""
        contexts: dict[str, list[str]] = {}
        for name, value in headers:
            lowered = name.lower()
            if lowered in ADDRESS_HEADERS or lowered in AUTH_HEADERS:
                for email in extract_emails(value):
                    names = contexts.setdefault(email, [])
                    if name not in names:
                        names.append(name)
        return list(contexts), contexts

    def _collect_ips(
        self, headers: list[tuple[str, str]], hops: list[dict[str, Any]]
    ) -> dict[str, list[str]]:
        """Collect IP literals from Received hops, IP headers and auth headers."""
        contexts: dict[str, list[str]] = {}

        def remember(ip: str, context: str) -> None:
            names = contexts.setdefault(ip, [])
            if context not in names:
                names.append(context)

        for hop in hops:
            for ip in hop["ips"]:
                remember(ip, f"Received hop {hop['index']}")
        for name, value in headers:
            lowered = name.lower()
            if looks_like_ip_header(name):
                for ip in extract_ips(value):
                    remember(ip, name)
        return contexts

    def _auth(
        self, headers: list[tuple[str, str]]
    ) -> tuple[list[str], list[str], set[str]]:
        """Build auth-result section lines and a compact summary."""
        lines: list[str] = []
        summary: list[str] = []
        methods: set[str] = set()
        for name, value in headers:
            lowered = name.lower()
            if lowered in {"authentication-results", "arc-authentication-results"}:
                parsed = parse_auth_results(value)
                lines.append(f"{name}: {util.truncate(value, 320)}")
                if not parsed:
                    lines.append("  - no method=result clause could be parsed")
                for item in parsed:
                    methods.add(item["method"])
                    summary.append(f"{item['method']}={item['result']}")
                    detail = f" ({item['detail']})" if item["detail"] else ""
                    lines.append(f"  - {item['method']}={item['result']}{detail}")
            elif lowered == "received-spf":
                parsed = parse_received_spf(value)
                lines.append(f"{name}: {util.truncate(value, 320)}")
                if parsed["result"]:
                    methods.add("spf")
                    summary.append(f"spf={parsed['result']} (Received-SPF)")
                    extras = [
                        f"client-ip={parsed['client_ip']}" if parsed["client_ip"] else "",
                        f"helo={parsed['helo']}" if parsed["helo"] else "",
                        f"envelope-from={parsed['envelope_from']}" if parsed["envelope_from"] else "",
                    ]
                    extras = [extra for extra in extras if extra]
                    lines.append(
                        f"  - result={parsed['result']}" + (f"; {'; '.join(extras)}" if extras else "")
                    )
        return lines, summary, methods


MODULE = HeadersModule()
