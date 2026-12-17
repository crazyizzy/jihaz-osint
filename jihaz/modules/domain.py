"""DOMAIN module: DNS records, email authentication, CT, RDAP and web probes.

All lookups use public data. DNS goes through DNS-over-HTTPS via
:mod:`jihaz.modules.dnsutil`; certificate transparency uses crt.sh;
registration data uses RDAP (rdap.org). Optional HTTPS probes for
``security.txt`` and ``robots.txt`` are plain public GETs and can be disabled
with the ``http_probe`` option.
"""
from __future__ import annotations

import json
import re
import secrets
import urllib.parse
from typing import Any

from .. import util
from . import dnsutil
from .base import ModuleContext, ModuleResult, OSINTModule

CRT_URL = "https://crt.sh/?q={query}&output=json"
RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
DNS_TYPES = ("NS", "A", "AAAA", "MX", "TXT", "CNAME", "CAA", "SOA")
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "mail")
MAX_CRT_NAMES = 200
MAX_CRT_CERTS = 25
MAX_CONTACTS = 20
MAX_ROBOTS_PATHS = 40
MAX_ROBOTS_SITEMAPS = 20
HTTP_PROBE_MAX_CHARS = 200_000

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BOOL_TRUE = {"1", "true", "yes", "on"}
_BOOL_FALSE = {"0", "false", "no", "off"}
_REDACTED_HINTS = ("redacted", "privacy", "not disclosed", "data protected", "gdpr")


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


def _ip_version(value: Any) -> int:
    """Return 4 or 6 for a valid IP literal, else 0."""
    try:
        return util.parse_ip(value).version
    except ValueError:
        return 0


def txt_value(raw: Any) -> str:
    """Return a TXT record value with DoH quoting removed."""
    text = str(raw).strip()
    if text.startswith('"'):
        chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', text)
        if chunks:
            return "".join(chunks)
    return text.strip('"')


def parse_spf(record: str) -> dict[str, Any]:
    """Parse an SPF record into mechanisms, qualifiers and policy fields."""
    tokens = str(record).strip().split()
    parsed: dict[str, Any] = {
        "record": str(record).strip(),
        "includes": [],
        "ip4": [],
        "ip6": [],
        "a": [],
        "mx": [],
        "ptr": [],
        "exists": [],
        "all": "",
        "redirect": "",
        "exp": "",
        "mechanisms": [],
    }
    for token in tokens[1:]:
        low = token.lower()
        if low.startswith("redirect="):
            parsed["redirect"] = token.split("=", 1)[1]
            continue
        if low.startswith("exp="):
            parsed["exp"] = token.split("=", 1)[1]
            continue
        qualifier = "+"
        body = token
        if body[:1] in "+-~?":
            qualifier, body = body[0], body[1:]
        name, _, argument = body.partition(":")
        name = name.lower()
        parsed["mechanisms"].append({"qualifier": qualifier, "name": name, "value": argument})
        if name == "include" and argument:
            parsed["includes"].append(argument)
        elif name in {"ip4", "ip6"} and argument:
            parsed[name].append(argument)
        elif name in {"a", "mx", "ptr", "exists"}:
            parsed[name].append(argument)
        elif name == "all" and not argument:
            parsed["all"] = qualifier + "all"
    return parsed


def parse_dmarc(record: str) -> dict[str, str]:
    """Parse DMARC ``tag=value`` pairs (keys lowercased)."""
    tags: dict[str, str] = {}
    for chunk in str(record).split(";"):
        key, sep, value = chunk.partition("=")
        if sep and key.strip():
            tags[key.strip().lower()] = value.strip()
    return tags


def is_dkim_record(value: str) -> bool:
    """True when a TXT record at a DKIM selector looks like a DKIM key record."""
    low = str(value).lower()
    return "v=dkim1" in low or "p=" in low


def parse_mx(values: list[str]) -> list[tuple[int, str]]:
    """Parse MX record strings (``10 mail.example.com.``) into (pref, host)."""
    parsed: list[tuple[int, str]] = []
    for value in values:
        parts = str(value).split()
        if len(parts) != 2:
            continue
        try:
            pref = int(parts[0])
        except ValueError:
            pref = 0
        host = parts[1].rstrip(".").lower()
        if host:
            parsed.append((pref, host))
    return sorted(parsed)


def parse_caa(values: list[str]) -> list[dict[str, str]]:
    """Parse CAA records into flag/tag/value dicts."""
    out: list[dict[str, str]] = []
    for value in values:
        parts = str(value).split(None, 2)
        if len(parts) != 3:
            continue
        flag, tag, data = parts
        out.append({"flag": flag, "tag": tag.lower(), "value": data.strip().strip('"')})
    return out


def parse_security_txt(text: str, *, max_values: int = 50) -> dict[str, list[str]]:
    """Parse security.txt ``Field: value`` lines into lowercase-key lists."""
    fields: dict[str, list[str]] = {}
    for raw_line in str(text).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not key or not value:
            continue
        bucket = fields.setdefault(key, [])
        if len(bucket) < max_values and value not in bucket:
            bucket.append(value)
    return fields


def parse_robots(text: str, *, max_paths: int = 200) -> dict[str, list[str]]:
    """Extract Allow/Disallow paths and Sitemap URLs from robots.txt text."""
    out: dict[str, list[str]] = {"allow": [], "disallow": [], "sitemap": []}
    for raw_line in str(text).splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if key == "sitemap":
            if value not in out["sitemap"] and len(out["sitemap"]) < max_paths:
                out["sitemap"].append(value)
        elif key in {"allow", "disallow"}:
            if value not in out[key] and len(out[key]) < max_paths:
                out[key].append(value)
    return out


def parse_crt_json(text: str) -> list[dict[str, Any]]:
    """Parse crt.sh JSON output; reject HTML, empty and error payloads."""
    stripped = str(text or "").lstrip()
    if not stripped:
        raise ValueError("empty response")
    if stripped.startswith("<"):
        raise ValueError("HTML response instead of JSON (crt.sh error page or rate limit?)")
    try:
        data = json.loads(stripped)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"invalid JSON ({exc})") from exc
    if isinstance(data, dict):
        message = data.get("error") or data.get("message") or "unexpected JSON object"
        raise ValueError(str(message)[:200])
    if not isinstance(data, list):
        raise ValueError("unexpected JSON payload type")
    return [entry for entry in data if isinstance(entry, dict)]


def clean_host(value: Any) -> str:
    """Return a lowercase hostname with leading wildcard/dot stripped, or ''."""
    host = str(value).strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    host = host.lstrip(".")
    if not host or "_" in host:
        return ""
    return host if _HOST_RE.match(host) else ""


def _in_scope(host: str, scope: str) -> bool:
    """True when ``host`` equals ``scope`` or is a subdomain of it."""
    if not scope:
        return True
    return host == scope or host.endswith("." + scope)


def extract_ct(entries: list[dict[str, Any]], *, scope: str = "") -> dict[str, Any]:
    """Extract names, wildcard names, issuers and serials from crt.sh entries."""
    names: set[str] = set()
    wildcards: set[str] = set()
    issuers: set[str] = set()
    serials: list[tuple[str, str, str]] = []
    seen_serials: set[str] = set()
    earliest = ""
    latest = ""
    for entry in entries:
        raw_names = [str(entry.get("common_name") or "")]
        raw_names.extend(str(entry.get("name_value") or "").splitlines())
        for raw in raw_names:
            name = raw.strip().lower()
            if not name:
                continue
            is_wildcard = name.startswith("*.")
            host = clean_host(name)
            if not host or not _in_scope(host, scope):
                continue
            names.add(host)
            if is_wildcard:
                wildcards.add(host)
        issuer = str(entry.get("issuer_name") or "").strip()
        if issuer:
            issuers.add(issuer[:250])
        when = str(entry.get("not_before") or "").strip()
        if when:
            earliest = when if not earliest or when < earliest else earliest
            latest = when if not latest or when > latest else latest
        serial = str(entry.get("serial_number") or "").strip()
        if serial and serial not in seen_serials:
            seen_serials.add(serial)
            serials.append((serial, issuer, when))
    return {
        "names": sorted(names),
        "wildcards": sorted(wildcards),
        "issuers": sorted(issuers),
        "serials": serials,
        "entry_count": len(entries),
        "earliest": earliest,
        "latest": latest,
    }


def vcard_fn(entity: Any) -> str:
    """Return the jCard ``fn`` (formatted name) of an RDAP entity, or ''."""
    if not isinstance(entity, dict):
        return ""
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    for prop in vcard[1]:
        if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
            return str(prop[3]).strip()
    return ""


def _walk_entities(items: Any, out: list[dict[str, Any]], depth: int = 0) -> None:
    """Recursively collect RDAP entities into ``out`` (bounded depth)."""
    if not isinstance(items, list) or depth > 3:
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        public_ids: list[dict[str, str]] = []
        ids = item.get("publicIds")
        if isinstance(ids, list):
            for pid in ids:
                if isinstance(pid, dict):
                    public_ids.append(
                        {"type": str(pid.get("type") or ""), "identifier": str(pid.get("identifier") or "")}
                    )
        out.append(
            {
                "fn": vcard_fn(item),
                "roles": [str(r) for r in item.get("roles") or []],
                "handle": str(item.get("handle") or ""),
                "public_ids": public_ids,
            }
        )
        _walk_entities(item.get("entities"), out, depth + 1)


def parse_rdap_domain(data: Any) -> dict[str, Any]:
    """Extract registrar, events, statuses, nameservers and entities from RDAP."""
    out: dict[str, Any] = {
        "handle": "",
        "name": "",
        "statuses": [],
        "events": {},
        "nameservers": [],
        "entities": [],
        "registrar": "",
        "registrar_id": "",
    }
    if not isinstance(data, dict):
        return out
    out["handle"] = str(data.get("handle") or "")
    out["name"] = str(data.get("ldhName") or data.get("unicodeName") or "")
    out["statuses"] = [str(s) for s in data.get("status") or [] if s]
    events = data.get("events")
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction") or "").strip().lower()
            date = str(event.get("eventDate") or "").strip()
            if action and date and action not in out["events"]:
                out["events"][action] = date
    nameservers = data.get("nameservers")
    if isinstance(nameservers, list):
        for ns in nameservers:
            if not isinstance(ns, dict):
                continue
            name = str(ns.get("ldhName") or "").strip().lower().rstrip(".")
            if name and name not in out["nameservers"]:
                out["nameservers"].append(name)
    entities: list[dict[str, Any]] = []
    _walk_entities(data.get("entities"), entities)
    out["entities"] = entities
    for entity in entities:
        if "registrar" in entity["roles"]:
            out["registrar"] = entity["fn"] or entity["handle"]
            for pub in entity.get("public_ids", []):
                if pub["type"].lower() == "iana registrar id" and pub["identifier"]:
                    out["registrar_id"] = pub["identifier"]
            break
    return out


def is_redacted(value: str) -> bool:
    """True for RDAP privacy-redaction placeholders."""
    low = str(value).lower()
    return any(hint in low for hint in _REDACTED_HINTS)


def _risk_hints(
    domain: str,
    dns_info: dict[str, Any],
    email_info: dict[str, Any],
    cert_info: dict[str, Any],
) -> tuple[list[str], str]:
    """Build factual observations and a conservative risk level."""
    obs: list[str] = []
    risk = "info"
    spf = email_info.get("spf")
    if spf is None:
        if email_info.get("spf_evaluated", True):
            obs.append("SPF :: no v=spf1 record found (risk hint; not proof of spoofability)")
            risk = "low"
        else:
            obs.append("SPF :: could not be evaluated (TXT lookup failed)")
    else:
        if spf.get("all") == "+all":
            obs.append("SPF :: all mechanism is '+all' (permissive policy)")
            risk = "low"
        elif not spf.get("all"):
            obs.append("SPF :: record has no explicit all mechanism")
    dmarc = email_info.get("dmarc")
    if dmarc is None:
        if email_info.get("dmarc_failed"):
            obs.append("DMARC :: could not be evaluated (lookup failed)")
        else:
            obs.append(f"DMARC :: no DMARC record at _dmarc.{domain} (risk hint)")
            risk = "low"
    else:
        policy = str(dmarc.get("p", "")).lower()
        if policy == "none":
            obs.append("DMARC :: policy p=none (monitoring only; not enforced)")
            risk = "low"
        elif policy:
            suffix = f", sp={dmarc.get('sp')}" if dmarc.get("sp") else ""
            obs.append(f"DMARC :: policy p={policy}{suffix}")
        else:
            obs.append("DMARC :: record present but no p= policy found")
    if email_info.get("dkim_errors"):
        obs.append("DKIM :: some common selector lookups failed; absence below is not meaningful")
    elif not email_info.get("dkim"):
        obs.append("DKIM :: no common selectors confirmed (absence here does not prove DKIM is unused)")
    wildcard = dns_info.get("wildcard")
    if wildcard is True:
        obs.append(f"WILDCARD DNS :: {dns_info.get('wildcard_detail', 'appears enabled')}")
    elif wildcard is None:
        obs.append(f"WILDCARD DNS :: check inconclusive ({dns_info.get('wildcard_detail', 'error')})")
    else:
        obs.append("WILDCARD DNS :: no wildcard match for a random label (heuristic)")
    if cert_info.get("wildcards"):
        names = ", ".join(f"*.{n}" for n in cert_info["wildcards"][:10])
        obs.append(f"CT :: wildcard names observed in certificates: {names}")
    if not obs:
        obs.append("No risk hints from the checks performed.")
    return obs, risk


class DomainModule(OSINTModule):
    """Passive-first domain intelligence with optional public HTTPS probes."""

    key = "domain"
    name = "DOMAIN"
    description = (
        "DNS, SPF/DMARC/DKIM, certificate transparency subdomains, RDAP registration "
        "and optional public HTTPS probes"
    )
    category = "infrastructure"
    target_label = "DOMAIN"
    order = 10
    option_help = {
        "http_probe": (
            "Fetch https://<domain>/.well-known/security.txt and robots.txt via public HTTPS GET "
            "(default true; set false to skip active requests)"
        ),
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Enumerate public DNS, email-authentication, CT, RDAP and web data."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        try:
            domain = util.normalize_domain(target)
        except ValueError as exc:
            return res.fail(str(exc))
        res.target = domain
        res.title = f"{self.name}: {domain}"
        raw: dict[str, Any] = {"domain": domain}
        seen: set[tuple[str, str, str]] = set()
        _add_finding(res, seen, "domain", domain, "target validation", confidence="high")
        res.add_section("TARGET", [f"Domain :: {domain}"])

        dns_info = self._dns(ctx, domain, res, seen, raw)
        email_info = self._email_auth(ctx, domain, dns_info, res, seen, raw)
        cert_info = self._certificates(ctx, domain, res, seen, raw)
        self._rdap(ctx, domain, res, seen, raw)
        http_probe = _opt_bool(opts.get("http_probe"), True)
        self._web_probes(ctx, domain, res, seen, raw, http_probe=http_probe)

        observations, risk = _risk_hints(domain, dns_info, email_info, cert_info)
        res.add_section("OBSERVATIONS", observations)
        res.risk = risk  # type: ignore[assignment]
        res.raw = raw
        return res

    # -- DNS ------------------------------------------------------------------
    def _dns(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        """Collect DoH records, derive findings and run a wildcard-DNS probe."""
        records: dict[str, list[str]] = {}
        failed: list[str] = []
        for rtype in DNS_TYPES:
            try:
                values = dnsutil.resolve_values(ctx.http, domain, rtype, timeout=10.0)
            except Exception as exc:  # noqa: BLE001 - per-source failure
                res.error(f"DNS {rtype}: {exc}")
                failed.append(rtype)
                values = []
            if rtype == "TXT":
                values = [txt_value(v) for v in values]
            records[rtype] = values

        lines = ["Source :: DNS-over-HTTPS (Google Public DNS, Cloudflare fallback)"]
        for rtype in DNS_TYPES:
            values = records.get(rtype, [])
            if not values:
                lines.append(f"{rtype:<5} :: (none)")
                continue
            for value in values[:50]:
                lines.append(f"{rtype:<5} :: {util.truncate(value, 300)}")
            if len(values) > 50:
                lines.append(f"{rtype:<5} :: ... {len(values) - 50} more not shown")
        res.add_section("DNS RECORDS (DoH)", lines)

        source = "DNS-over-HTTPS"
        for value in records.get("A", []):
            if _ip_version(value) == 4:
                _add_finding(res, seen, "ip", value, source, confidence="high", detail=f"A record for {domain}")
        for value in records.get("AAAA", []):
            if _ip_version(value) == 6:
                _add_finding(
                    res, seen, "ipv6", value, source, confidence="high", detail=f"AAAA record for {domain}"
                )
        for value in records.get("NS", []):
            _add_finding(
                res, seen, "host", value.rstrip("."), source, confidence="high", detail=f"NS record for {domain}"
            )
        for value in records.get("CNAME", []):
            _add_finding(
                res, seen, "host", value.rstrip("."), source, confidence="high",
                detail=f"CNAME record for {domain}",
            )
        for pref, host in parse_mx(records.get("MX", [])):
            _add_finding(
                res, seen, "host", host, source, confidence="high",
                detail=f"MX record (preference {pref}) for {domain}",
            )
        for caa in parse_caa(records.get("CAA", [])):
            value = caa["value"]
            if caa["tag"] in {"issue", "issuewild"} and value and value != ";":
                _add_finding(
                    res, seen, "org", value, "DNS-over-HTTPS (CAA)", confidence="medium",
                    detail=f"CAA {caa['tag']} authorizes this CA for {domain}",
                )
            elif caa["tag"] == "iodef" and value.startswith(("http://", "https://")):
                _add_finding(
                    res, seen, "url", value, "DNS-over-HTTPS (CAA)", confidence="medium",
                    detail="CAA iodef reporting URL",
                )

        # Passive heuristic check for wildcard DNS using a random label.
        wildcard: bool | None = None
        wildcard_detail = ""
        label = f"jihaz-wc-{secrets.token_hex(6)}.{domain}"
        try:
            probe = dnsutil.resolve_values(ctx.http, label, "A", timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            res.error(f"DNS wildcard probe: {exc}")
            wildcard_detail = f"Wildcard DNS check inconclusive ({exc})"
        else:
            wildcard = bool(probe)
            if wildcard:
                wildcard_detail = (
                    f"Wildcard DNS appears enabled: random label {label.split('.', 1)[0]} resolved "
                    f"({', '.join(probe[:3])})"
                )
            else:
                wildcard_detail = "No wildcard DNS observed for a random label (heuristic check)."

        raw["dns"] = records
        raw["dns_failed_types"] = failed
        raw["wildcard_dns"] = wildcard
        return {
            "records": records,
            "failed": failed,
            "wildcard": wildcard,
            "wildcard_detail": wildcard_detail,
        }

    # -- email authentication --------------------------------------------------
    def _email_auth(
        self,
        ctx: ModuleContext,
        domain: str,
        dns_info: dict[str, Any],
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        """Parse SPF/DMARC and confirm DKIM records for common selectors."""
        records = dns_info.get("records", {})
        failed = set(dns_info.get("failed", []))
        txts = records.get("TXT", [])
        spf_record = next((t for t in txts if t.lower().startswith("v=spf1")), "")
        spf_info = parse_spf(spf_record) if spf_record else None
        spf_evaluated = "TXT" not in failed
        lines: list[str] = []
        if spf_info:
            lines.append(f"SPF :: {util.truncate(spf_info['record'], 400)}")
            lines.append("SPF all policy :: " + (spf_info["all"] or "(no all mechanism)"))
            for key in ("includes", "ip4", "ip6"):
                if spf_info.get(key):
                    lines.append(f"SPF {key} :: {', '.join(spf_info[key][:20])}")
            if spf_info.get("redirect"):
                lines.append(f"SPF redirect :: {spf_info['redirect']}")
        elif spf_evaluated:
            lines.append("SPF :: NOT FOUND (no v=spf1 TXT record)")
        else:
            lines.append("SPF :: not evaluated (TXT lookup failed)")

        dmarc_info: dict[str, str] | None = None
        dmarc_failed = False
        try:
            dmarc_txts = dnsutil.txt_records(ctx.http, "_dmarc." + domain, timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            dmarc_txts = []
            dmarc_failed = True
            res.error(f"DMARC lookup: {exc}")
        dmarc_record = next((t for t in dmarc_txts if t.lower().startswith("v=dmarc1")), "")
        if dmarc_record:
            dmarc_info = parse_dmarc(dmarc_record)
            lines.append(f"DMARC :: {util.truncate(dmarc_record, 400)}")
            for tag in ("p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "ri"):
                if dmarc_info.get(tag):
                    if tag == "p":
                        label = "policy"
                    elif tag == "sp":
                        label = "subdomain policy"
                    else:
                        label = tag
                    lines.append(f"DMARC {label} :: {util.truncate(dmarc_info[tag], 300)}")
        elif dmarc_failed:
            lines.append("DMARC :: not evaluated (lookup failed)")
        else:
            lines.append(f"DMARC :: NOT FOUND at _dmarc.{domain}")

        confirmed: list[dict[str, str]] = []
        dkim_errors: list[str] = []
        for selector in DKIM_SELECTORS:
            try:
                values = dnsutil.txt_records(ctx.http, f"{selector}._domainkey.{domain}", timeout=10.0)
            except Exception as exc:  # noqa: BLE001
                dkim_errors.append(f"{selector}: {exc}")
                continue
            record = next((v for v in values if is_dkim_record(v)), "")
            if not record:
                continue
            confirmed.append({"selector": selector, "record": record})
            host = f"{selector}._domainkey.{domain}"
            _add_finding(
                res, seen, "host", host, "DNS-over-HTTPS", confidence="high",
                detail="DKIM selector confirmed (TXT record present)",
            )
            lines.append(f"DKIM {selector} :: {util.truncate(record, 300)}")
        if dkim_errors:
            res.error("DKIM selector lookups: " + "; ".join(dkim_errors)[:400])
        if not confirmed:
            if dkim_errors:
                lines.append("DKIM :: no confirmed record for tested selectors; some lookups failed")
            else:
                lines.append(
                    "DKIM :: no confirmed record for tested selectors "
                    f"({', '.join(DKIM_SELECTORS)})"
                )

        raw["email_auth"] = {
            "spf": spf_info,
            "dmarc": dmarc_info,
            "dmarc_failed": dmarc_failed,
            "dkim": [
                {"selector": c["selector"], "record": util.truncate(c["record"], 500)} for c in confirmed
            ],
        }
        res.add_section("EMAIL AUTHENTICATION", lines)
        return {
            "spf": spf_info,
            "spf_evaluated": spf_evaluated,
            "dmarc": dmarc_info,
            "dmarc_failed": dmarc_failed,
            "dkim": confirmed,
            "dkim_errors": dkim_errors,
        }

    # -- certificate transparency ---------------------------------------------
    def _certificates(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        """Query crt.sh for in-scope certificate names and serials."""
        empty: dict[str, Any] = {
            "names": [],
            "wildcards": [],
            "issuers": [],
            "serials": [],
            "earliest": "",
            "latest": "",
        }
        query = urllib.parse.quote(f"%.{domain}", safe="")
        url = CRT_URL.format(query=query)
        try:
            text = ctx.http.get(url, timeout=30.0)
            entries = parse_crt_json(text)
        except Exception as exc:  # noqa: BLE001
            res.error(f"crt.sh: {exc}")
            res.add_section("SUBDOMAINS (crt.sh)", ["Query failed — see errors."])
            res.add_section("CERTIFICATES (crt.sh)", ["Query failed — see errors."])
            raw["crt"] = {"error": str(exc)}
            return empty

        info = extract_ct(entries, scope=domain)
        names = info["names"]
        shown = names[:MAX_CRT_NAMES]
        lines = [
            "Source :: crt.sh certificate transparency (public, passive)",
            f"Unique in-scope certificate names :: {len(names)} (showing {len(shown)})",
        ]
        if len(names) > len(shown):
            lines.append(
                f"Truncated: showing first {len(shown)} of {len(names)} names (cap {MAX_CRT_NAMES})."
            )
        if info["wildcards"]:
            lines.append("Wildcard names :: " + ", ".join(f"*.{n}" for n in info["wildcards"][:20]))
        if shown:
            lines.extend(shown)
        else:
            lines.append("No in-scope certificate names found.")
        res.add_section("SUBDOMAINS (crt.sh)", lines)
        for name in shown:
            etype = "domain" if name == domain else "subdomain"
            detail = "certificate CN/SAN" + (" (wildcard stripped)" if name in info["wildcards"] else "")
            _add_finding(res, seen, etype, name, "crt.sh", confidence="high", detail=detail)

        serials = info["serials"]
        cert_lines = [
            "Source :: crt.sh certificate transparency (public, passive)",
            f"Certificate entries returned :: {info['entry_count']}",
            f"Unique certificate serials :: {len(serials)}",
        ]
        if info["issuers"]:
            cert_lines.append(f"Issuers ({len(info['issuers'])}) :: " + "; ".join(info["issuers"][:10]))
        if info["earliest"]:
            cert_lines.append(f"Earliest certificate not_before :: {info['earliest']}")
        if info["latest"]:
            cert_lines.append(f"Latest certificate not_before :: {info['latest']}")
        cert_findings = serials[:MAX_CRT_CERTS]
        if len(serials) > len(cert_findings):
            cert_lines.append(
                f"Certificate-serial findings capped at {MAX_CRT_CERTS} "
                f"({len(serials) - len(cert_findings)} more unique serials not emitted)."
            )
        res.add_section("CERTIFICATES (crt.sh)", cert_lines)
        for serial, issuer, when in cert_findings:
            parts = []
            if issuer:
                parts.append(f"issuer={issuer}")
            if when:
                parts.append(f"not_before={when}")
            _add_finding(res, seen, "cert", serial, "crt.sh", confidence="high", detail="; ".join(parts))

        raw["crt"] = {
            "names": shown,
            "names_total": len(names),
            "wildcards": info["wildcards"],
            "entry_count": info["entry_count"],
            "serial_total": len(serials),
            "issuers": info["issuers"][:20],
            "earliest": info["earliest"],
            "latest": info["latest"],
        }
        return info

    # -- RDAP -----------------------------------------------------------------
    def _rdap(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        """Fetch and parse RDAP registration data, treating 404 as a note."""
        url = RDAP_DOMAIN_URL.format(domain=urllib.parse.quote(domain, safe=""))
        try:
            data = ctx.http.get_json(url, timeout=20.0)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status", None) == 404:
                res.add_section(
                    "REGISTRATION (RDAP)",
                    ["No RDAP record found (HTTP 404; TLD may lack RDAP or domain may be unregistered)."],
                )
                raw["rdap"] = {"status": 404}
                return {}
            res.error(f"RDAP: {exc}")
            res.add_section("REGISTRATION (RDAP)", ["Lookup failed — see errors."])
            raw["rdap"] = {"error": str(exc)}
            return {}

        info = parse_rdap_domain(data)
        lines: list[str] = []
        if info["handle"]:
            lines.append(f"Handle :: {info['handle']}")
        if info["name"]:
            lines.append(f"Name :: {info['name']}")
        if info["registrar"]:
            reg = info["registrar"]
            if info["registrar_id"]:
                reg += f" (IANA ID {info['registrar_id']})"
            lines.append(f"Registrar :: {reg}")
        for action, date in info["events"].items():
            lines.append(f"{action.title()} :: {date}")
        if info["statuses"]:
            lines.append("Statuses :: " + ", ".join(info["statuses"]))
        if info["nameservers"]:
            for ns in info["nameservers"]:
                lines.append(f"Nameserver :: {ns}")
        else:
            lines.append("Nameservers :: (none reported)")
        entity_parts: list[str] = []
        for entity in info["entities"][:15]:
            if not entity["fn"] and not entity["handle"]:
                continue
            roles = ",".join(entity["roles"]) or "no-role"
            entity_parts.append(f"{roles}={entity['fn'] or entity['handle']}")
        if entity_parts:
            lines.append("Entities :: " + "; ".join(entity_parts))
        res.add_section("REGISTRATION (RDAP)", lines or ["RDAP returned no fields."])

        if info["name"]:
            _add_finding(
                res, seen, "domain", info["name"].lower(), "RDAP", confidence="high",
                detail="registered domain name (ldhName)",
            )
        if info["registrar"]:
            _add_finding(res, seen, "org", info["registrar"], "RDAP", confidence="high", detail="registrar")
        for ns in info["nameservers"]:
            _add_finding(res, seen, "host", ns, "RDAP", confidence="high", detail="nameserver")
        for entity in info["entities"][:15]:
            fn = entity["fn"]
            if not fn or is_redacted(fn) or fn == info["registrar"]:
                continue
            roles = ", ".join(entity["roles"]) or "unknown"
            _add_finding(res, seen, "org", fn, "RDAP", confidence="medium", detail=f"entity roles: {roles}")

        raw["rdap"] = {
            "handle": info["handle"],
            "name": info["name"],
            "registrar": info["registrar"],
            "registrar_id": info["registrar_id"],
            "events": info["events"],
            "statuses": info["statuses"],
            "nameservers": info["nameservers"],
        }
        return info

    # -- optional active public probes ----------------------------------------
    def _web_probes(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
        *,
        http_probe: bool,
    ) -> None:
        """Run the optional active public HTTPS probes, or note they are disabled."""
        if not http_probe:
            res.add_section("SECURITY.TXT (active GET)", ["Skipped: option http_probe=false."])
            res.add_section("ROBOTS.TXT (active GET)", ["Skipped: option http_probe=false."])
            raw["http_probe"] = False
            return
        raw["http_probe"] = True
        try:
            configured = float(getattr(ctx.config, "timeout", 8.0) or 8.0)
        except (TypeError, ValueError):
            configured = 8.0
        timeout = max(3.0, min(configured, 8.0))
        self._security_txt(ctx, domain, res, seen, raw, timeout)
        self._robots_txt(ctx, domain, res, seen, raw, timeout)

    def _security_txt(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
        timeout: float,
    ) -> None:
        """Fetch and parse security.txt over HTTPS; add contacts/URLs as findings."""
        section = "SECURITY.TXT (active GET)"
        url = f"https://{domain}/.well-known/security.txt"
        try:
            text = ctx.http.get(url, timeout=timeout, headers={"Accept": "text/plain"})
        except Exception as exc:  # noqa: BLE001
            status = getattr(exc, "status", None)
            if isinstance(status, int) and 400 <= status < 500:
                res.add_section(section, [f"Not available (HTTP {status})."])
                raw["security_txt"] = {"status": status}
            else:
                res.error(f"security.txt probe: {exc}")
                res.add_section(section, ["Probe failed — see errors."])
                raw["security_txt"] = {"error": str(exc)}
            return
        if len(text) > HTTP_PROBE_MAX_CHARS:
            text = text[:HTTP_PROBE_MAX_CHARS]
        fields = parse_security_txt(text)
        if not fields:
            res.add_section(section, ["Fetched, but no security.txt fields were parsed."])
            raw["security_txt"] = {"fields": {}}
            return
        lines = ["Source :: active public HTTPS GET (RFC 9116 security.txt)"]
        known = ("contact", "expires", "canonical", "policy", "preferred-languages",
                 "encryption", "acknowledgments", "hiring")
        for key in known:
            for value in fields.get(key, [])[:10]:
                lines.append(f"{key.title()} :: {util.truncate(value, 300)}")
        if len(lines) == 1:
            for key, values in list(fields.items())[:10]:
                lines.append(f"{key.title()} :: {util.truncate(values[0], 300)}")
        res.add_section(section, lines)

        source = "security.txt (active GET)"
        for contact in fields.get("contact", [])[:MAX_CONTACTS]:
            low = contact.lower()
            if low.startswith("mailto:"):
                address = urllib.parse.unquote(contact[7:].split("?", 1)[0].strip())
                try:
                    email = util.normalize_email(address)
                except ValueError:
                    continue
                _add_finding(
                    res, seen, "email", email, source, confidence="medium", detail="security.txt Contact"
                )
            elif low.startswith(("http://", "https://")):
                try:
                    clean = util.validate_http_url(contact)
                except ValueError:
                    continue
                _add_finding(
                    res, seen, "url", clean, source, confidence="medium", detail="security.txt Contact"
                )
        added = 0
        for key in ("canonical", "policy", "encryption", "acknowledgments", "hiring"):
            for value in fields.get(key, []):
                if added >= MAX_CONTACTS:
                    break
                if not value.lower().startswith(("http://", "https://")):
                    continue
                try:
                    clean = util.validate_http_url(value)
                except ValueError:
                    continue
                _add_finding(
                    res, seen, "url", clean, source, confidence="medium", detail=f"security.txt {key}"
                )
                added += 1
        raw["security_txt"] = {"fields": {k: v[:10] for k, v in fields.items()}}

    def _robots_txt(
        self,
        ctx: ModuleContext,
        domain: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
        timeout: float,
    ) -> None:
        """Fetch and parse robots.txt over HTTPS; add sitemap URLs as findings."""
        section = "ROBOTS.TXT (active GET)"
        url = f"https://{domain}/robots.txt"
        try:
            text = ctx.http.get(url, timeout=timeout, headers={"Accept": "text/plain"})
        except Exception as exc:  # noqa: BLE001
            status = getattr(exc, "status", None)
            if isinstance(status, int) and 400 <= status < 500:
                res.add_section(section, [f"Not available (HTTP {status})."])
                raw["robots"] = {"status": status}
            else:
                res.error(f"robots.txt probe: {exc}")
                res.add_section(section, ["Probe failed — see errors."])
                raw["robots"] = {"error": str(exc)}
            return
        if len(text) > HTTP_PROBE_MAX_CHARS:
            text = text[:HTTP_PROBE_MAX_CHARS]
        robots = parse_robots(text)
        allow, disallow, sitemaps = robots["allow"], robots["disallow"], robots["sitemap"]
        lines = [
            "Source :: active public HTTPS GET (robots.txt; paths are not fetched)",
            f"Allow entries :: {len(allow)}; Disallow entries :: {len(disallow)}; Sitemaps :: {len(sitemaps)}",
        ]
        for path in allow[:MAX_ROBOTS_PATHS]:
            lines.append(f"Allow :: {util.truncate(path, 200)}")
        for path in disallow[:MAX_ROBOTS_PATHS]:
            lines.append(f"Disallow :: {util.truncate(path, 200)}")
        for sm in sitemaps[:MAX_ROBOTS_SITEMAPS]:
            lines.append(f"Sitemap :: {util.truncate(sm, 300)}")
        if (
            len(allow) > MAX_ROBOTS_PATHS
            or len(disallow) > MAX_ROBOTS_PATHS
            or len(sitemaps) > MAX_ROBOTS_SITEMAPS
        ):
            lines.append("Some robots.txt entries were truncated in this section.")
        res.add_section(section, lines)
        source = "robots.txt (active GET)"
        for sm in sitemaps[:MAX_ROBOTS_SITEMAPS]:
            try:
                clean = util.validate_http_url(sm)
            except ValueError:
                continue
            _add_finding(
                res, seen, "url", clean, source, confidence="high", detail="robots.txt Sitemap"
            )
        raw["robots"] = {"allow": allow[:40], "disallow": disallow[:40], "sitemap": sitemaps[:20]}


MODULE = DomainModule()
