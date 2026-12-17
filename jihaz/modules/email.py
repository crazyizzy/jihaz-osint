"""EMAIL module: validation, mail DNS, Gravatar profile and breach exposure.

All network access goes through ``ctx.http`` and DNS-over-HTTPS goes through
:mod:`jihaz.modules.dnsutil`. XposedOrNot is queried as an unverified
third-party source; HIBP is queried only when ``config.hibp_api_key`` is set.
Breach results from the two sources are reported separately and never merged
silently.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
from typing import Any

from .. import util
from . import dnsutil
from .base import ModuleContext, ModuleResult, OSINTModule

GRAVATAR_URL = "https://secure.gravatar.com/{hash}.json"
XON_URL = "https://api.xposedornot.com/v1/check-email/{email}"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=true"

_BOOL_TRUE = {"1", "true", "yes", "on", "y"}
_BOOL_FALSE = {"0", "false", "no", "off", "n", ""}
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_STATUS_RE = re.compile(r"\bHTTP\s+(\d{3})\b")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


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


def _exc_status(exc: BaseException) -> int | None:
    """Return an HTTP status code carried by an exception, when available."""
    for attr in ("status", "code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and 100 <= value <= 599:
            return value
    match = _STATUS_RE.search(str(exc))
    return int(match.group(1)) if match else None


def _truthy(value: Any) -> bool:
    """Interpret booleans and Gravatar-style 'true'/'false' strings."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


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


# -- pure parsing helpers -----------------------------------------------------
def gravatar_hash(email: str) -> str:
    """Return the MD5 hex digest Gravatar uses for a normalized email address."""
    return hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()


def parse_mx_answers(answers: list[dict[str, Any]]) -> list[tuple[int, str]]:
    """Parse DoH MX answer records into (preference, hostname), sorted."""
    parsed: list[tuple[int, str]] = []
    for answer in answers or []:
        if not isinstance(answer, dict):
            continue
        parts = str(answer.get("data") or "").split()
        if len(parts) != 2:
            continue
        host = parts[1].rstrip(".").strip().lower()
        if not host:
            continue
        try:
            preference = int(parts[0])
        except ValueError:
            preference = 0
        parsed.append((preference, host))
    return sorted(parsed)


def parse_spf(record: str) -> dict[str, Any]:
    """Split an SPF record into mechanisms, includes, IP networks and policy."""
    parsed: dict[str, Any] = {
        "terms": [],
        "includes": [],
        "ip4": [],
        "ip6": [],
        "a": [],
        "mx": [],
        "all": "",
        "redirect": "",
        "exp": "",
    }
    tokens = str(record or "").strip().split()
    for token in tokens[1:]:
        parsed["terms"].append(token)
        low = token.lower()
        body = low[1:] if low[:1] in "+-~?" else low
        if low.startswith("redirect="):
            parsed["redirect"] = token.split("=", 1)[1]
        elif low.startswith("exp="):
            parsed["exp"] = token.split("=", 1)[1]
        elif body.startswith("include:"):
            parsed["includes"].append(token.split(":", 1)[1])
        elif body.startswith("ip4:"):
            parsed["ip4"].append(token.split(":", 1)[1])
        elif body.startswith("ip6:"):
            parsed["ip6"].append(token.split(":", 1)[1])
        elif body == "a" or body.startswith("a:") or body.startswith("a/"):
            parsed["a"].append(token)
        elif body == "mx" or body.startswith("mx:") or body.startswith("mx/"):
            parsed["mx"].append(token)
        elif body == "all":
            parsed["all"] = token
    return parsed


def parse_dmarc(record: str) -> dict[str, str]:
    """Parse a DMARC record into its tag dictionary."""
    tags: dict[str, str] = {}
    for part in str(record or "").split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        if key:
            tags[key] = value.strip()
    return tags


def parse_gravatar(data: Any) -> dict[str, Any] | None:
    """Return the first Gravatar profile entry, or None when no profile exists."""
    if not isinstance(data, dict):
        return None
    entries = data.get("entry")
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict) and entry:
                return entry
        return None
    if any(key in data for key in ("profileUrl", "displayName", "preferredUsername", "accounts")):
        return data
    return None


def parse_hibp_breaches(data: Any) -> list[dict[str, str]]:
    """Normalise an HIBP breachedaccount response into {'name', 'extra'} dicts."""
    if not isinstance(data, list):
        raise ValueError(f"expected a JSON list, got {type(data).__name__}")
    breaches: list[dict[str, str]] = []
    for item in data:
        extra: list[str] = []
        if isinstance(item, str):
            name = item.strip()
        elif isinstance(item, dict):
            name = str(item.get("Name") or item.get("name") or "").strip()
            if item.get("BreachDate"):
                extra.append(f"breach_date={util.truncate(item['BreachDate'], 40)}")
            classes = item.get("DataClasses")
            if isinstance(classes, list) and classes:
                extra.append("data_classes=" + ", ".join(str(c) for c in classes[:8]))
            if "IsVerified" in item:
                extra.append(f"verified={str(_truthy(item['IsVerified'])).lower()}")
            if "IsSensitive" in item:
                extra.append(f"sensitive={str(_truthy(item['IsSensitive'])).lower()}")
        else:
            continue
        if name:
            breaches.append({"name": util.truncate(name, 200), "extra": "; ".join(extra)})
    return breaches


def parse_xon_breaches(data: Any) -> tuple[str, list[str]]:
    """Return ('found'|'none'|'error', sorted breach names) for XposedOrNot JSON."""
    if not isinstance(data, dict):
        raise ValueError(f"expected a JSON object, got {type(data).__name__}")
    names: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, str):
            if value.strip():
                names.append(value.strip())
        elif isinstance(value, list):
            for item in value:
                collect(item)
        elif isinstance(value, dict):
            for key in ("breach", "name", "breach_name", "Name"):
                found = value.get(key)
                if isinstance(found, str) and found.strip():
                    names.append(found.strip())
                    return

    if "breaches" in data:
        collect(data.get("breaches"))
    elif "breach_names" in data:
        collect(data.get("breach_names"))
    elif isinstance(data.get("Error"), str) or isinstance(data.get("error"), str):
        return "none", []
    elif str(data.get("status") or "").lower() == "success":
        return "none", []
    else:
        return "error", []
    unique = sorted({util.truncate(name, 200) for name in names if name.strip()}, key=str.lower)
    return ("found" if unique else "none"), unique


def email_pivot_links(email: str) -> list[str]:
    """Return manual search pivot links (none of them are queried here)."""
    quoted = urllib.parse.quote(f'"{email}"', safe="")
    local, domain = email.rsplit("@", 1)
    parts_query = urllib.parse.quote(f'"{local}" "{domain}"', safe="")
    return [
        f"Google (quoted email): https://www.google.com/search?q={quoted}",
        f"Google (local part + domain): https://www.google.com/search?q={parts_query}",
        f"DuckDuckGo (quoted email): https://html.duckduckgo.com/html/?q={quoted}",
    ]


class EmailModule(OSINTModule):
    """Email syntax, MX/SPF/DMARC, Gravatar profile and breach exposure."""

    key = "email"
    name = "EMAIL OSINT"
    description = (
        "Email validation, MX/SPF/DMARC via DoH, Gravatar profile by MD5, and breach exposure "
        "from XposedOrNot (unverified) plus HIBP when an API key is configured"
    )
    category = "identity"
    target_label = "EMAIL"
    order = 20
    option_help = {
        "gravatar": "query the public Gravatar profile JSON for the email's MD5 hash (true/false; default true)",
        "breaches": "query XposedOrNot and HIBP (when config.hibp_api_key is set) (true/false; default true)",
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Analyse an email address and return structured findings and sections."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        try:
            email = util.normalize_email("" if target is None else target)
        except ValueError as exc:
            return res.fail(str(exc))
        res.target = email
        res.title = f"{self.name}: {email}"
        local, domain = email.rsplit("@", 1)
        timeout = float(getattr(ctx.config, "timeout", 15.0) or 15.0)
        do_gravatar = _opt_bool(opts.get("gravatar"), True)
        do_breaches = _opt_bool(opts.get("breaches"), True)
        seen: set[tuple[str, str, str]] = set()
        _add_finding(
            res, seen, "email", email, "target validation",
            confidence="high", detail="normalized target email",
        )
        _add_finding(
            res, seen, "domain", domain, "target validation",
            confidence="high", detail=f"domain of {email}",
        )
        summary: list[str] = [f"Email: {email}", f"Domain: {domain}"]
        sections: dict[str, list[str]] = {}
        sections["VALIDATION"] = [
            f"Normalized email (syntax valid): {email}",
            f"Local part: {local} ({len(local)} chars)",
            f"Domain: {domain}",
            "Deliverability is NOT tested: this module performs no SMTP probing and sends no mail.",
        ]

        mx_lines, mx_hosts = self._mx(ctx, domain, res, seen, summary, timeout)
        sections["MAIL INFRASTRUCTURE (MX)"] = mx_lines
        spf_lines = self._spf(ctx, domain, res, summary, timeout)
        sections["SPF"] = spf_lines
        dmarc_lines = self._dmarc(ctx, domain, res, summary, timeout)
        sections["DMARC"] = dmarc_lines
        gravatar_lines, gravatar_found = self._gravatar(ctx, email, res, seen, summary, timeout, do_gravatar)
        sections["GRAVATAR PROFILE"] = gravatar_lines
        hibp_lines, xon_lines, hibp_names, xon_names = self._breaches(
            ctx, email, res, seen, summary, timeout, do_breaches
        )
        sections["BREACH STATUS: HIBP (CONFIRMED)"] = hibp_lines
        xon_section = list(xon_lines)
        if do_breaches:
            xon_section.append(
                "HIBP results are treated as confirmed breach-notification data; XposedOrNot is an "
                "aggregator and its list is labelled unverified."
            )
        sections["BREACH STATUS: XPOSEDORNOT (UNVERIFIED THIRD-PARTY)"] = xon_section
        sections["PIVOT LINKS (NOT QUERIED)"] = email_pivot_links(email)
        sections = {"SUMMARY": summary, **sections}
        for name, lines in sections.items():
            res.add_section(name, lines)
        res.raw = {
            "email": email,
            "domain": domain,
            "mx": mx_hosts,
            "gravatar_hash": gravatar_hash(email),
            "gravatar_profile": gravatar_found,
            "breaches": {
                "hibp": [item["name"] for item in hibp_names],
                "xposedornot": xon_names,
            },
        }
        return res

    # -- DNS ------------------------------------------------------------------
    def _mx(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        summary: list[str],
        timeout: float,
    ) -> tuple[list[str], list[str]]:
        """Look up MX records and the implicit A/AAAA fallback."""
        try:
            parsed = parse_mx_answers(dnsutil.resolve(ctx.http, domain, "MX", timeout=timeout))
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"DNS MX lookup failed for {domain}: {exc}")
            summary.append("MX: lookup failed")
            return ["MX lookup failed — mail routing could not be determined."], []
        if parsed:
            lines = [f"MX {preference}: {host}" for preference, host in parsed]
            for preference, host in parsed:
                _add_finding(
                    res, seen, "host", host, "DNS MX",
                    confidence="high", detail=f"MX preference {preference} for {domain}",
                )
            hosts = [host for _, host in parsed]
            shown = ", ".join(hosts[:5]) + (" ..." if len(hosts) > 5 else "")
            summary.append(f"MX: {len(hosts)} record(s): {shown}")
            return lines, hosts
        lines = ["No MX records returned for this domain."]
        try:
            a_values = dnsutil.resolve_values(ctx.http, domain, "A", timeout=timeout)
            aaaa_values = dnsutil.resolve_values(ctx.http, domain, "AAAA", timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"DNS A/AAAA fallback lookup failed for {domain}: {exc}")
            summary.append("MX: none; A/AAAA fallback lookup failed")
            return lines + ["A/AAAA fallback lookup failed."], []
        implicit: list[str] = []
        for value in a_values + aaaa_values:
            if value not in implicit:
                implicit.append(value)
        if implicit:
            lines.append(
                "Implicit MX fallback (no MX RR; RFC 5321 allows delivery to the domain's A/AAAA): "
                + ", ".join(implicit)
            )
            summary.append(f"MX: none; implicit A/AAAA fallback: {', '.join(implicit)}")
        else:
            lines.append("No A/AAAA records returned either; the domain may not exist or may not receive mail.")
            summary.append("MX: none; no A/AAAA fallback")
        return lines, []

    def _spf(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        summary: list[str],
        timeout: float,
    ) -> list[str]:
        """Look up and describe SPF TXT records."""
        try:
            txts = dnsutil.txt_records(ctx.http, domain, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"DNS TXT/SPF lookup failed for {domain}: {exc}")
            summary.append("SPF: lookup failed")
            return ["SPF lookup failed — SPF coverage unknown."]
        records = [record for record in txts if record.lower().startswith("v=spf1")]
        if not records:
            summary.append("SPF: none found")
            return ["No SPF (v=spf1) TXT record found for the domain."]
        lines = [f"SPF record: {records[0]}"]
        if len(records) > 1:
            lines.append(
                f"WARNING: {len(records)} SPF records found (RFC 7208 allows one; receivers may treat this as permerror)."
            )
            for extra in records[1:]:
                lines.append(f"Additional SPF record: {extra}")
        info = parse_spf(records[0])
        if info["all"]:
            lines.append(f"All-mechanism qualifier: {info['all']}")
        if info["includes"]:
            lines.append("Includes: " + ", ".join(info["includes"]))
        ip_terms = [f"ip4:{value}" for value in info["ip4"]] + [f"ip6:{value}" for value in info["ip6"]]
        if ip_terms:
            lines.append("IP mechanisms: " + ", ".join(ip_terms))
        if info["redirect"]:
            lines.append(f"Redirect: {info['redirect']}")
        if info["exp"]:
            lines.append(f"Explanation (exp): {info['exp']}")
        summary.append("SPF: present")
        return lines

    def _dmarc(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        summary: list[str],
        timeout: float,
    ) -> list[str]:
        """Look up and describe the DMARC TXT record."""
        try:
            txts = dnsutil.txt_records(ctx.http, "_dmarc." + domain, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"DNS DMARC lookup failed for {domain}: {exc}")
            summary.append("DMARC: lookup failed")
            return ["DMARC lookup failed — policy unknown."]
        records = [record for record in txts if record.lower().startswith("v=dmarc1")]
        if not records:
            summary.append("DMARC: none found")
            return [f"No DMARC (v=DMARC1) TXT record found at _dmarc.{domain}"]
        lines = [f"DMARC record: {records[0]}"]
        if len(records) > 1:
            lines.append(f"WARNING: {len(records)} DMARC records found (only one is valid).")
        tags = parse_dmarc(records[0])
        if tags:
            lines.append("Tags: " + ", ".join(f"{key}={value}" for key, value in tags.items()))
        summary.append(f"DMARC: present (p={tags.get('p', '?')})")
        return lines

    # -- Gravatar -------------------------------------------------------------
    def _gravatar(
        self,
        ctx: ModuleContext,
        email: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        summary: list[str],
        timeout: float,
        enabled: bool,
    ) -> tuple[list[str], bool]:
        """Fetch and extract the public Gravatar profile by MD5 hash."""
        digest = gravatar_hash(email)
        url = GRAVATAR_URL.format(hash=digest)
        lines = [f"Hash (MD5 of normalized email): {digest}", f"JSON endpoint: {url}"]
        if not enabled:
            lines.append("Skipped: disabled by option gravatar=false.")
            summary.append("Gravatar profile: not checked")
            return lines, False
        try:
            data = ctx.http.get_json(url, headers={"Accept": "application/json"}, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            if _exc_status(exc) == 404:
                lines.append("No public Gravatar profile for this email hash (HTTP 404).")
                summary.append("Gravatar profile: none")
            else:
                res.error(f"Gravatar lookup failed: {exc}")
                lines.append("Gravatar lookup failed — profile could not be checked.")
                summary.append("Gravatar profile: lookup failed")
            return lines, False
        entry = parse_gravatar(data)
        if not entry:
            lines.append("Gravatar returned no profile data for this hash.")
            summary.append("Gravatar profile: none")
            return lines, False
        request_hash = str(entry.get("requestHash") or "")
        if request_hash and request_hash.lower() != digest.lower():
            lines.append(
                f"NOTE: response requestHash {request_hash} differs from the computed MD5 {digest}; treat with caution."
            )
        self._gravatar_fields(entry, email, res, seen, lines)
        summary.append("Gravatar profile: found")
        return lines, True

    def _gravatar_fields(
        self,
        entry: dict[str, Any],
        email: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        lines: list[str],
    ) -> None:
        """Add Gravatar profile fields to sections and findings."""
        def text(key: str, limit: int = 300) -> str:
            return util.truncate(util.strip_ansi(str(entry.get(key) or "")).strip(), limit)

        profile_url = _clean_url(entry.get("profileUrl"))
        display = text("displayName", 120)
        username = text("preferredUsername", 64)
        lines.append(f"Profile: {profile_url or '(no profileUrl)'}")
        if display:
            lines.append(f"Display name: {display}")
        if username:
            lines.append(f"Preferred username: {username}")
        for key, label in (
            ("pronouns", "Pronouns"),
            ("currentLocation", "Location (self-reported)"),
            ("job_title", "Job title (self-reported)"),
            ("company", "Company (self-reported)"),
        ):
            value = text(key, 120)
            if value:
                lines.append(f"{label}: {value}")
        about = text("aboutMe", 300)
        if about:
            lines.append(f"About: {about}")
        if profile_url:
            _add_finding(
                res, seen, "url", profile_url, "Gravatar profile",
                confidence="high", detail="public Gravatar profile URL",
            )
        if username and _USERNAME_RE.fullmatch(username):
            _add_finding(
                res, seen, "username", username, "Gravatar profile",
                confidence="medium", detail=f"preferred username (display name: {display or '-'})",
            )
        if display:
            _add_finding(
                res, seen, "person", display, "Gravatar profile",
                confidence="low", detail="self-reported display name",
            )
        location = text("currentLocation", 120)
        if location:
            _add_finding(
                res, seen, "location", location, "Gravatar profile",
                confidence="low", detail="self-reported location",
            )
        company = text("company", 120)
        if company:
            _add_finding(
                res, seen, "org", company, "Gravatar profile",
                confidence="low", detail="self-reported company",
            )
        accounts = entry.get("accounts")
        if isinstance(accounts, list):
            lines.append(f"Linked accounts ({len(accounts)}):")
            for account in accounts[:30]:
                if not isinstance(account, dict):
                    continue
                service = util.strip_ansi(
                    str(account.get("shortname") or account.get("name") or account.get("domain") or "")
                ).strip()
                acct_user = util.strip_ansi(str(account.get("username") or "")).strip()
                acct_url = _clean_url(account.get("url"))
                verified = _truthy(account.get("verified"))
                shown = util.truncate(
                    util.strip_ansi(str(account.get("display") or acct_user or account.get("domain") or "")), 80
                )
                suffix = f" — {acct_url}" if acct_url else ""
                lines.append(
                    f"  - {service or 'account'}: {shown}" + suffix + (" [verified]" if verified else "")
                )
                source = f"Gravatar profile ({service or 'account'})"
                confidence = "high" if verified is True else "medium"
                if acct_url:
                    _add_finding(
                        res, seen, "url", acct_url, source,
                        confidence=confidence, detail=f"linked account username={acct_user or '-'}",
                    )
                if acct_user and _USERNAME_RE.fullmatch(acct_user):
                    _add_finding(
                        res, seen, "username", acct_user, source,
                        confidence=confidence,
                        detail=f"linked account on {service or 'service'}; profile={acct_url or '-'}",
                    )
        emails = entry.get("emails")
        if isinstance(emails, list) and emails:
            lines.append("Emails on public profile:")
            for item in emails[:10]:
                if not isinstance(item, dict):
                    continue
                value = str(item.get("value") or "").strip()
                try:
                    normalized = util.normalize_email(value)
                except ValueError:
                    continue
                primary = _truthy(item.get("primary"))
                lines.append(f"  - {normalized}" + (" [primary]" if primary else ""))
                if normalized != email:
                    _add_finding(
                        res, seen, "email", normalized, "Gravatar profile",
                        confidence="medium",
                        detail="email listed on the public Gravatar profile" + (" (primary)" if primary else ""),
                    )
        urls = entry.get("urls")
        if isinstance(urls, list) and urls:
            lines.append("Links on public profile:")
            for item in urls[:10]:
                if not isinstance(item, dict):
                    continue
                clean = _clean_url(item.get("value"))
                if not clean:
                    continue
                title = util.strip_ansi(str(item.get("title") or "")).strip()
                lines.append(f"  - {clean}" + (f" — {util.truncate(title, 80)}" if title else ""))
                _add_finding(
                    res, seen, "url", clean, "Gravatar profile",
                    confidence="medium",
                    detail="linked URL" + (f" ({util.truncate(title, 80)})" if title else ""),
                )
        contact = entry.get("contactInfo")
        if isinstance(contact, list) and contact:
            lines.append("Contact info on public profile:")
            for item in contact[:10]:
                if not isinstance(item, dict):
                    continue
                value = util.strip_ansi(str(item.get("value") or "")).strip()
                if not value:
                    continue
                kind = util.strip_ansi(str(item.get("type") or "contact")).strip()
                lines.append(f"  - {kind}: {util.truncate(value, 120)}")
                clean = _clean_url(value)
                if clean:
                    _add_finding(
                        res, seen, "url", clean, "Gravatar profile contactInfo",
                        confidence="medium", detail="public contact link on Gravatar profile",
                    )

    # -- breaches -------------------------------------------------------------
    def _breaches(
        self,
        ctx: ModuleContext,
        email: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        summary: list[str],
        timeout: float,
        enabled: bool,
    ) -> tuple[list[str], list[str], list[dict[str, str]], list[str]]:
        """Query HIBP (keyed) and XposedOrNot (keyless) separately."""
        if not enabled:
            summary.append("Breaches: not checked (disabled by option breaches=false)")
            note = ["Skipped: disabled by option breaches=false."]
            return note, list(note), [], []
        hibp_lines, hibp_names = self._hibp(ctx, email, res, seen, summary, timeout)
        xon_lines, xon_names = self._xon(ctx, email, res, seen, summary, timeout)
        return hibp_lines, xon_lines, hibp_names, xon_names

    def _hibp(
        self,
        ctx: ModuleContext,
        email: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        summary: list[str],
        timeout: float,
    ) -> tuple[list[str], list[dict[str, str]]]:
        """Query HIBP v3 breachedaccount only when an API key is configured."""
        key = str(getattr(ctx.config, "hibp_api_key", "") or "").strip()
        if not key:
            summary.append("Breaches (HIBP, confirmed): not checked (no API key)")
            return [
                "Skipped: no HIBP API key configured (config.hibp_api_key). HIBP requires a key."
            ], []
        url = HIBP_URL.format(email=urllib.parse.quote(email, safe=""))
        try:
            data = ctx.http.get_json(
                url, headers={"hibp-api-key": key, "Accept": "application/json"}, timeout=timeout
            )
        except Exception as exc:  # noqa: BLE001 - per-source failure
            status = _exc_status(exc)
            if status == 404:
                summary.append("Breaches (HIBP, confirmed): none found")
                return ["HIBP: no breaches found for this email (HTTP 404)."], []
            if status == 401:
                res.error("HIBP rejected the configured API key (HTTP 401); breach status unverified.")
                summary.append("Breaches (HIBP, confirmed): lookup failed (key rejected)")
                return ["HIBP lookup failed: API key rejected (HTTP 401)."], []
            if status == 429:
                res.error("HIBP rate limit reached (HTTP 429); retry later.")
                summary.append("Breaches (HIBP, confirmed): lookup failed (rate limited)")
                return ["HIBP rate limit reached — breach status unverified."], []
            res.error(f"HIBP lookup failed: {exc}")
            summary.append("Breaches (HIBP, confirmed): lookup failed")
            return ["HIBP lookup failed — breach status unverified."], []
        try:
            breaches = parse_hibp_breaches(data)
        except ValueError as exc:
            res.error(f"HIBP returned unexpected data: {exc}")
            summary.append("Breaches (HIBP, confirmed): lookup failed (bad response)")
            return ["HIBP returned unexpected data — breach status unverified."], []
        if not breaches:
            summary.append("Breaches (HIBP, confirmed): none found")
            return ["HIBP: no breaches found for this email."], []
        lines = [
            f"[BREACH] {item['name']}" + (f" ({item['extra']})" if item["extra"] else "")
            for item in breaches
        ]
        for item in breaches:
            _add_finding(
                res, seen, "breach", item["name"], "HIBP",
                confidence="high",
                detail=f"email={email}; source=HIBP (confirmed breach-notification data)"
                + (f"; {item['extra']}" if item["extra"] else ""),
            )
        summary.append(f"Breaches (HIBP, confirmed): {len(breaches)}")
        return lines, breaches

    def _xon(
        self,
        ctx: ModuleContext,
        email: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        summary: list[str],
        timeout: float,
    ) -> tuple[list[str], list[str]]:
        """Query the keyless XposedOrNot check-email API (best effort)."""
        url = XON_URL.format(email=urllib.parse.quote(email, safe=""))
        try:
            data = ctx.http.get_json(url, headers={"Accept": "application/json"}, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            status = _exc_status(exc)
            if status == 404:
                summary.append("Breaches (XposedOrNot, unverified): none found")
                return ["XposedOrNot: no breach records returned for this email (HTTP 404)."], []
            if status == 429:
                res.error("XposedOrNot rate limit reached (HTTP 429); retry later.")
                summary.append("Breaches (XposedOrNot, unverified): lookup failed (rate limited)")
                return ["XposedOrNot rate limit reached — unverified breach status unavailable."], []
            res.error(f"XposedOrNot lookup failed: {exc}")
            summary.append("Breaches (XposedOrNot, unverified): lookup failed")
            return ["XposedOrNot lookup failed — unverified breach status unavailable."], []
        try:
            state, names = parse_xon_breaches(data)
        except ValueError as exc:
            res.error(f"XposedOrNot returned unexpected data: {exc}")
            summary.append("Breaches (XposedOrNot, unverified): lookup failed (bad response)")
            return ["XposedOrNot returned unexpected data."], []
        if state == "found":
            for name in names:
                _add_finding(
                    res, seen, "breach", name, "XposedOrNot",
                    confidence="medium",
                    detail=f"email={email}; third-party aggregator list, not independently verified",
                )
            summary.append(f"Breaches (XposedOrNot, unverified): {len(names)}")
            return [f"[UNVERIFIED BREACH] {name}" for name in names], names
        if state == "none":
            summary.append("Breaches (XposedOrNot, unverified): none found")
            return ["XposedOrNot: no breach records found for this email."], []
        summary.append("Breaches (XposedOrNot, unverified): status unknown")
        return ["XposedOrNot: response did not contain a breach list; status unknown."], []


MODULE = EmailModule()
