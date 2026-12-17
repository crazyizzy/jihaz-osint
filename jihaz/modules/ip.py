"""IP module: keyless geolocation/ASN, Shodan InternetDB, RDAP, PTR and keyed reputation.

All network access goes through ``ctx.http``. AbuseIPDB and VirusTotal are used
only when their API keys are present in the configuration; otherwise a section
note is emitted instead of an error.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from .. import util
from . import dnsutil
from .base import ModuleContext, ModuleResult, OSINTModule

IPWHO_URL = "https://ipwho.is/{ip}"
IPAPI_URL = "https://ipapi.co/{ip}/json/"
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
RDAP_IP_URL = "https://rdap.org/ip/{ip}"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays={days}"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_REDACTED_HINTS = ("redacted", "privacy", "not disclosed", "data protected", "gdpr")


def _opt_int(value: Any, default: int, lo: int, hi: int) -> int:
    """Parse an integer option and clamp it to [lo, hi]."""
    if value is None:
        return default
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, number))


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


def _int_or_none(value: Any) -> int | None:
    """Best-effort integer conversion; returns None for missing/invalid input."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _asn_label(value: Any) -> str:
    """Normalise an ASN (``15169``, ``AS15169``) to ``AS15169``, or return ''."""
    if value is None:
        return ""
    text = str(value).strip().upper()
    if text.startswith("AS"):
        digits = text[2:]
        return f"AS{digits}" if digits.isdigit() else ""
    return f"AS{text}" if text.isdigit() else ""


def _number_text(value: Any) -> str:
    """Return a plain string for a numeric JSON value (never for booleans)."""
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _str_list(value: Any) -> list[str]:
    """Convert a list/dict/string JSON field into a deduplicated list of strings."""
    if isinstance(value, dict):
        value = list(value.keys())
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        if item is None or isinstance(item, (dict, list)):
            continue
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
    return out


def format_epoch(value: Any) -> str:
    """Format a Unix timestamp as ISO-8601 UTC, or return ''."""
    try:
        stamp = int(value)
    except (TypeError, ValueError):
        return ""
    if stamp <= 0:
        return ""
    try:
        return datetime.fromtimestamp(stamp, tz=timezone.utc).replace(microsecond=0).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def parse_geo(source: str, data: Any) -> dict[str, Any]:
    """Normalise ipwho.is / ipapi.co JSON into a common field dict."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": "", "fields": {}}
    if not isinstance(data, dict):
        out["error"] = "unexpected response type"
        return out
    if source == "ipwho.is":
        if data.get("success") is False:
            out["error"] = str(data.get("message") or "lookup failed")
            return out
        connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
        timezone_info = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}
        fields = {
            "asn": _asn_label(connection.get("asn")),
            "org": str(connection.get("org") or connection.get("isp") or ""),
            "isp": str(connection.get("isp") or ""),
            "domain": str(connection.get("domain") or ""),
            "city": str(data.get("city") or ""),
            "region": str(data.get("region") or ""),
            "country": str(data.get("country") or ""),
            "country_code": str(data.get("country_code") or ""),
            "latitude": _number_text(data.get("latitude")),
            "longitude": _number_text(data.get("longitude")),
            "timezone": str(timezone_info.get("id") or ""),
        }
    else:
        if data.get("error"):
            out["error"] = str(data.get("reason") or "lookup failed")
            return out
        fields = {
            "asn": _asn_label(data.get("asn")),
            "org": str(data.get("org") or ""),
            "isp": "",
            "domain": "",
            "city": str(data.get("city") or ""),
            "region": str(data.get("region") or ""),
            "country": str(data.get("country_name") or ""),
            "country_code": str(data.get("country_code") or ""),
            "latitude": _number_text(data.get("latitude")),
            "longitude": _number_text(data.get("longitude")),
            "timezone": str(data.get("timezone") or ""),
        }
    out["fields"] = fields
    out["ok"] = bool(fields["asn"] or fields["org"] or fields["city"] or fields["country"])
    return out


def parse_internetdb(data: Any) -> dict[str, Any]:
    """Normalise a Shodan InternetDB response."""
    if not isinstance(data, dict):
        raise ValueError("unexpected InternetDB response")
    ports: list[int] = []
    raw_ports = data.get("ports")
    if isinstance(raw_ports, list):
        for item in raw_ports:
            try:
                port = int(item)
            except (TypeError, ValueError):
                continue
            if 0 < port < 65536 and port not in ports:
                ports.append(port)
    hostnames: list[str] = []
    for host in _str_list(data.get("hostnames")):
        clean = host.lower().rstrip(".")
        if clean and clean not in hostnames:
            hostnames.append(clean)
    vulns = _str_list(data.get("vulns"))
    return {
        "ip": str(data.get("ip") or ""),
        "hostnames": hostnames,
        "cpes": _str_list(data.get("cpes")),
        "tags": _str_list(data.get("tags")),
        "vulns": vulns,
        "ports": sorted(ports),
        "cve_count": sum(1 for item in vulns if _CVE_RE.match(item.upper())),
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
        out.append(
            {
                "fn": vcard_fn(item),
                "roles": [str(r) for r in item.get("roles") or []],
                "handle": str(item.get("handle") or ""),
            }
        )
        _walk_entities(item.get("entities"), out, depth + 1)


def parse_rdap_ip(data: Any) -> dict[str, Any]:
    """Extract handle, netblock, CIDRs and entities from an RDAP IP response."""
    out: dict[str, Any] = {
        "handle": "",
        "name": "",
        "start": "",
        "end": "",
        "type": "",
        "country": "",
        "parent": "",
        "statuses": [],
        "cidrs": [],
        "entities": [],
    }
    if not isinstance(data, dict):
        return out
    out["handle"] = str(data.get("handle") or "")
    out["name"] = str(data.get("name") or "")
    out["start"] = str(data.get("startAddress") or "")
    out["end"] = str(data.get("endAddress") or "")
    out["type"] = str(data.get("type") or "")
    out["country"] = str(data.get("country") or "")
    out["parent"] = str(data.get("parentHandle") or "")
    out["statuses"] = [str(s) for s in data.get("status") or [] if s]
    raw_cidrs = data.get("cidr0_cidrs")
    if isinstance(raw_cidrs, list):
        for item in raw_cidrs:
            if not isinstance(item, dict):
                continue
            prefix = item.get("v4prefix") or item.get("v6prefix") or ""
            length = item.get("length")
            if not prefix or length is None:
                continue
            try:
                cidr = str(ipaddress.ip_network(f"{prefix}/{int(length)}", strict=False))
            except (TypeError, ValueError):
                continue
            if cidr not in out["cidrs"]:
                out["cidrs"].append(cidr)
    entities: list[dict[str, Any]] = []
    _walk_entities(data.get("entities"), entities)
    out["entities"] = entities
    return out


def parse_abuseipdb(data: Any) -> dict[str, Any]:
    """Normalise an AbuseIPDB ``/check`` response."""
    if not isinstance(data, dict):
        raise ValueError("unexpected AbuseIPDB response")
    payload = data.get("data")
    if not isinstance(payload, dict):
        errors = data.get("errors")
        raise ValueError(str(errors)[:160] if errors else "unexpected AbuseIPDB response")

    def flag(key: str) -> bool | None:
        """Return a boolean JSON flag, or None when absent/not a boolean."""
        value = payload.get(key)
        return bool(value) if isinstance(value, bool) else None

    return {
        "score": _int_or_none(payload.get("abuseConfidenceScore")),
        "total_reports": _int_or_none(payload.get("totalReports")),
        "distinct_users": _int_or_none(payload.get("numDistinctUsers")),
        "last_reported": str(payload.get("lastReportedAt") or ""),
        "usage_type": str(payload.get("usageType") or ""),
        "isp": str(payload.get("isp") or ""),
        "domain": str(payload.get("domain") or ""),
        "country": str(payload.get("countryCode") or ""),
        "is_tor": flag("isTor"),
        "is_whitelisted": flag("isWhitelisted"),
        "is_public": flag("isPublic"),
    }


def parse_virustotal(data: Any) -> dict[str, Any]:
    """Normalise a VirusTotal API v3 IP-address response."""
    if not isinstance(data, dict):
        raise ValueError("unexpected VirusTotal response")
    payload = data.get("data")
    attrs = payload.get("attributes") if isinstance(payload, dict) else None
    if not isinstance(attrs, dict):
        error = data.get("error")
        raise ValueError(str(error)[:200] if error else "unexpected VirusTotal response")
    stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else {}
    votes = attrs.get("total_votes") if isinstance(attrs.get("total_votes"), dict) else {}
    return {
        "malicious": _int_or_none(stats.get("malicious")),
        "suspicious": _int_or_none(stats.get("suspicious")),
        "harmless": _int_or_none(stats.get("harmless")),
        "undetected": _int_or_none(stats.get("undetected")),
        "timeout": _int_or_none(stats.get("timeout")),
        "reputation": _int_or_none(attrs.get("reputation")),
        "harmless_votes": _int_or_none(votes.get("harmless")),
        "malicious_votes": _int_or_none(votes.get("malicious")),
        "as_owner": str(attrs.get("as_owner") or ""),
        "asn": _asn_label(attrs.get("asn")),
        "network": str(attrs.get("network") or ""),
        "country": str(attrs.get("country") or ""),
        "rir": str(attrs.get("regional_internet_registry") or ""),
        "tags": _str_list(attrs.get("tags")),
        "last_analysis": format_epoch(attrs.get("last_analysis_date")),
        "last_modification": format_epoch(attrs.get("last_modification_date")),
    }


def is_redacted(value: str) -> bool:
    """True for RDAP privacy-redaction placeholders."""
    low = str(value).lower()
    return any(hint in low for hint in _REDACTED_HINTS)


def _risk_hints(
    internetdb: dict[str, Any] | None,
    abuse: dict[str, Any] | None,
    virustotal: dict[str, Any] | None,
) -> tuple[list[str], str]:
    """Build factual risk indicators and a conservative risk level."""
    obs: list[str] = []
    levels = {"info": 0, "low": 1, "medium": 2, "high": 3}
    risk = "info"

    def bump(level: str) -> None:
        """Raise the risk level if the new level is higher."""
        nonlocal risk
        if levels[level] > levels[risk]:
            risk = level

    if internetdb:
        cve_count = int(internetdb.get("cve_count") or 0)
        if cve_count:
            obs.append(
                f"INTERNETDB :: {cve_count} CVE(s) listed for this IP "
                "(potential exposure; not proof of exploitation)"
            )
            bump("low" if cve_count < 5 else "medium")
        else:
            obs.append("INTERNETDB :: no CVEs listed (absence does not prove the host is patched)")
        if internetdb.get("ports"):
            obs.append(f"INTERNETDB :: {len(internetdb['ports'])} port(s) observed")
    if abuse and abuse.get("score") is not None:
        score = int(abuse["score"])
        reports = abuse.get("total_reports")
        obs.append(f"ABUSEIPDB :: abuse confidence score {score}/100 (reports: {reports})")
        if score >= 90:
            bump("high")
        elif score >= 50:
            bump("medium")
        elif score > 0:
            bump("low")
    if virustotal:
        malicious = int(virustotal.get("malicious") or 0)
        suspicious = int(virustotal.get("suspicious") or 0)
        if malicious or suspicious:
            obs.append(f"VIRUSTOTAL :: malicious tags={malicious}, suspicious tags={suspicious}")
            if malicious >= 10:
                bump("high")
            elif malicious >= 3:
                bump("medium")
            elif malicious or suspicious:
                bump("low")
        else:
            obs.append("VIRUSTOTAL :: no malicious or suspicious vendor tags reported")
    if not obs:
        obs.append("No risk indicators available from the sources queried.")
    return obs, risk


class IPModule(OSINTModule):
    """IP intelligence from public/keyed sources via HTTPS."""

    key = "ip"
    name = "IP ADDRESS"
    description = (
        "Geolocation/ASN, Shodan InternetDB ports and CVEs, RDAP netblock, PTR "
        "and optional AbuseIPDB/VirusTotal reputation"
    )
    category = "infrastructure"
    target_label = "IP ADDRESS"
    order = 20
    option_help = {
        "abuse_max_age_days": (
            "AbuseIPDB lookback window in days, 1-365 (default 90; only used when "
            "config.abuseipdb_api_key is set)"
        ),
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Enrich an IPv4/IPv6 address with public and keyed-source data."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        try:
            ip = util.parse_ip(target)
        except ValueError as exc:
            return res.fail(str(exc))
        ip_text = str(ip)
        res.target = ip_text
        res.title = f"{self.name}: {ip_text}"
        raw: dict[str, Any] = {"ip": ip_text, "version": ip.version}
        seen: set[tuple[str, str, str]] = set()
        etype = "ipv6" if ip.version == 6 else "ip"
        _add_finding(res, seen, etype, ip_text, "target validation", confidence="high")
        public = util.is_public_ip(ip)
        target_lines = [f"IP :: {ip_text}", f"Version :: IPv{ip.version}"]
        scope = "public (globally routable)" if public else "non-public (private/reserved/CGNAT/loopback)"
        target_lines.append("Scope :: " + scope)
        if not public:
            target_lines.append(
                "Note :: external geolocation and reputation results may be empty or inapplicable."
            )
        res.add_section("TARGET", target_lines)

        self._geo(ctx, ip_text, res, seen, raw)
        internetdb = self._internetdb(ctx, ip_text, res, seen, raw)
        self._rdap(ctx, ip_text, res, seen, raw)
        self._reverse_dns(ctx, ip, ip_text, res, seen, raw)
        days = _opt_int(opts.get("abuse_max_age_days"), 90, 1, 365)
        abuse = self._abuseipdb(ctx, ip_text, res, seen, raw, days)
        virustotal = self._virustotal(ctx, ip_text, res, seen, raw)

        observations, risk = _risk_hints(internetdb, abuse, virustotal)
        res.add_section("RISK INDICATORS", observations)
        res.risk = risk  # type: ignore[assignment]
        res.raw = raw
        return res

    # -- keyless geolocation / ASN -------------------------------------------
    def _geo(
        self,
        ctx: ModuleContext,
        ip_text: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Look up geolocation/ASN, falling back from ipwho.is to ipapi.co."""
        quoted = urllib.parse.quote(ip_text, safe=":")
        attempts = (
            ("ipwho.is", IPWHO_URL.format(ip=quoted)),
            ("ipapi.co", IPAPI_URL.format(ip=quoted)),
        )
        errors: list[str] = []
        for source, url in attempts:
            try:
                data = ctx.http.get_json(url, timeout=10.0)
            except Exception as exc:  # noqa: BLE001 - try fallback source
                errors.append(f"{source}: {exc}")
                continue
            parsed = parse_geo(source, data)
            if not parsed["ok"]:
                errors.append(f"{source}: {parsed['error'] or 'no usable fields'}")
                continue
            fields = parsed["fields"]
            lines = [f"Source :: {source} (public HTTPS API; geolocation is approximate)"]
            labels = (
                ("ASN", "asn"),
                ("Organization", "org"),
                ("ISP", "isp"),
                ("Connection domain", "domain"),
                ("City", "city"),
                ("Region", "region"),
                ("Country", "country"),
                ("Country code", "country_code"),
                ("Latitude", "latitude"),
                ("Longitude", "longitude"),
                ("Timezone", "timezone"),
            )
            for label, key in labels:
                if fields.get(key):
                    lines.append(f"{label} :: {util.truncate(fields[key], 200)}")
            res.add_section("GEOLOCATION / ASN", lines)

            finding_source = f"{source} (geolocation)"
            if fields["asn"]:
                _add_finding(
                    res, seen, "asn", fields["asn"], finding_source, confidence="medium",
                    detail=f"ASN for {ip_text}",
                )
            if fields["org"]:
                detail = ""
                if fields["isp"] and fields["isp"] != fields["org"]:
                    detail = f"ISP: {fields['isp']}"
                _add_finding(
                    res, seen, "org", fields["org"], finding_source, confidence="medium", detail=detail
                )
            if fields["domain"]:
                try:
                    network_domain = util.normalize_domain(fields["domain"])
                except ValueError:
                    network_domain = ""
                if network_domain:
                    _add_finding(
                        res, seen, "domain", network_domain, finding_source, confidence="low",
                        detail="connection/ISP domain reported by the geolocation source",
                    )
            location = ", ".join(
                part for part in (fields["city"], fields["region"], fields["country"]) if part
            )
            if location:
                _add_finding(
                    res, seen, "location", location, finding_source, confidence="low",
                    detail="approximate geolocation of the IP",
                )
            if fields["latitude"] and fields["longitude"]:
                _add_finding(
                    res, seen, "coordinate", f"{fields['latitude']}, {fields['longitude']}",
                    finding_source, confidence="low", detail="approximate geolocation of the IP",
                )
            raw["geo"] = {"source": source, **fields}
            return parsed
        res.error("Geolocation/ASN: " + " | ".join(errors))
        res.add_section("GEOLOCATION / ASN", ["Lookup failed — see errors."])
        raw["geo"] = {"error": " | ".join(errors)}
        return None

    # -- Shodan InternetDB ----------------------------------------------------
    def _internetdb(
        self,
        ctx: ModuleContext,
        ip_text: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Query Shodan InternetDB and emit port/host/service/CVE findings."""
        url = INTERNETDB_URL.format(ip=urllib.parse.quote(ip_text, safe=":"))
        try:
            data = ctx.http.get_json(url, timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status", None) == 404:
                res.add_section("SHODAN INTERNETDB", ["No InternetDB record for this address (HTTP 404)."])
                raw["internetdb"] = {"status": 404}
                return None
            res.error(f"Shodan InternetDB: {exc}")
            res.add_section("SHODAN INTERNETDB", ["Lookup failed — see errors."])
            raw["internetdb"] = {"error": str(exc)}
            return None
        try:
            info = parse_internetdb(data)
        except ValueError as exc:
            res.error(f"Shodan InternetDB: {exc}")
            res.add_section("SHODAN INTERNETDB", ["Unexpected response — see errors."])
            raw["internetdb"] = {"error": str(exc)}
            return None

        lines = ["Source :: Shodan InternetDB (public HTTPS API; observed-data snapshot, may be stale)"]
        lines.append("Ports :: " + (", ".join(str(p) for p in info["ports"]) or "(none reported)"))
        lines.append("Hostnames :: " + (", ".join(info["hostnames"][:20]) or "(none reported)"))
        lines.append("Tags :: " + (", ".join(info["tags"][:20]) or "(none reported)"))
        lines.append("CPEs :: " + (", ".join(info["cpes"][:20]) or "(none reported)"))
        lines.append("Vulnerabilities :: " + (", ".join(info["vulns"][:50]) or "(none reported)"))
        if len(info["cpes"]) > 20:
            lines.append(f"CPEs truncated in this section: showing 20 of {len(info['cpes'])}.")
        if len(info["vulns"]) > 50:
            lines.append(
                f"Vulnerabilities truncated in this section: showing 50 of {len(info['vulns'])}."
            )
        res.add_section("SHODAN INTERNETDB", lines)

        source = "Shodan InternetDB"
        for port in info["ports"]:
            _add_finding(
                res, seen, "port", port, source, confidence="medium",
                detail=f"port observed by InternetDB for {ip_text}",
            )
        for host in info["hostnames"]:
            _add_finding(
                res, seen, "host", host, source, confidence="medium",
                detail=f"hostname associated with {ip_text}",
            )
        for cpe in info["cpes"]:
            _add_finding(
                res, seen, "service", cpe, source, confidence="medium", detail="CPE from InternetDB"
            )
        for cve in info["vulns"]:
            cve_text = cve.upper()
            if not _CVE_RE.match(cve_text):
                continue
            _add_finding(
                res, seen, "cve", cve_text, source, confidence="medium",
                detail="listed in InternetDB vulns for this IP (potential, not confirmed exploitation)",
            )
        raw["internetdb"] = {
            "ports": info["ports"],
            "hostnames": info["hostnames"],
            "cpes": info["cpes"][:50],
            "tags": info["tags"],
            "vulns": info["vulns"][:100],
            "cve_count": info["cve_count"],
        }
        return info

    # -- RDAP -----------------------------------------------------------------
    def _rdap(
        self,
        ctx: ModuleContext,
        ip_text: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Fetch an RDAP IP netblock and emit CIDR/org/location findings."""
        url = RDAP_IP_URL.format(ip=urllib.parse.quote(ip_text, safe=":"))
        try:
            data = ctx.http.get_json(url, timeout=15.0)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status", None) == 404:
                res.add_section(
                    "RDAP (IP NETBLOCK)",
                    ["No RDAP record found (HTTP 404; address may be private/unallocated)."],
                )
                raw["rdap"] = {"status": 404}
                return None
            res.error(f"RDAP: {exc}")
            res.add_section("RDAP (IP NETBLOCK)", ["Lookup failed — see errors."])
            raw["rdap"] = {"error": str(exc)}
            return None
        info = parse_rdap_ip(data)
        lines: list[str] = []
        for label, key in (
            ("Handle", "handle"),
            ("Netblock name", "name"),
            ("Type", "type"),
            ("Country", "country"),
            ("Start address", "start"),
            ("End address", "end"),
            ("Parent handle", "parent"),
        ):
            if info[key]:
                lines.append(f"{label} :: {info[key]}")
        if info["cidrs"]:
            lines.append("CIDR blocks :: " + ", ".join(info["cidrs"]))
        if info["statuses"]:
            lines.append("Statuses :: " + ", ".join(info["statuses"]))
        entity_parts: list[str] = []
        for entity in info["entities"][:15]:
            if not entity["fn"] and not entity["handle"]:
                continue
            roles = ",".join(entity["roles"]) or "no-role"
            entity_parts.append(f"{roles}={entity['fn'] or entity['handle']}")
        if entity_parts:
            lines.append("Entities :: " + "; ".join(entity_parts))
        res.add_section("RDAP (IP NETBLOCK)", lines or ["RDAP returned no fields."])

        for cidr in info["cidrs"]:
            _add_finding(
                res, seen, "cidr", cidr, "RDAP", confidence="high", detail=f"RDAP netblock for {ip_text}"
            )
        if info["name"]:
            _add_finding(
                res, seen, "org", info["name"], "RDAP", confidence="medium",
                detail="RDAP netblock name",
            )
        if info["country"]:
            _add_finding(
                res, seen, "location", info["country"], "RDAP", confidence="high",
                detail="RDAP netblock country code",
            )
        for entity in info["entities"][:15]:
            fn = entity["fn"]
            if not fn or is_redacted(fn):
                continue
            roles = ", ".join(entity["roles"]) or "unknown"
            _add_finding(
                res, seen, "org", fn, "RDAP", confidence="medium", detail=f"entity roles: {roles}"
            )
        raw["rdap"] = {
            "handle": info["handle"],
            "name": info["name"],
            "start": info["start"],
            "end": info["end"],
            "type": info["type"],
            "country": info["country"],
            "cidrs": info["cidrs"],
            "statuses": info["statuses"],
        }
        return info

    # -- reverse DNS ----------------------------------------------------------
    def _reverse_dns(
        self,
        ctx: ModuleContext,
        ip: Any,
        ip_text: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> list[str]:
        """Resolve PTR records via DNS-over-HTTPS and emit host findings."""
        try:
            values = dnsutil.resolve_values(ctx.http, ip.reverse_pointer, "PTR", timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            res.error(f"Reverse DNS (PTR): {exc}")
            res.add_section("REVERSE DNS (PTR)", ["Lookup failed — see errors."])
            raw["ptr"] = {"error": str(exc)}
            return []
        hosts = sorted({str(v).strip().rstrip(".").lower() for v in values if str(v).strip()})
        if hosts:
            lines = ["Source :: DNS-over-HTTPS PTR lookup"] + [f"PTR :: {host}" for host in hosts]
            res.add_section("REVERSE DNS (PTR)", lines)
            for host in hosts:
                _add_finding(
                    res, seen, "host", host, "DNS-over-HTTPS (PTR)", confidence="high",
                    detail=f"PTR record for {ip_text}",
                )
        else:
            res.add_section("REVERSE DNS (PTR)", ["No PTR record found."])
        raw["ptr"] = hosts
        return hosts

    # -- keyed sources --------------------------------------------------------
    def _abuseipdb(
        self,
        ctx: ModuleContext,
        ip_text: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
        days: int,
    ) -> dict[str, Any] | None:
        """Query AbuseIPDB when keyed, otherwise record a skip note (not an error)."""
        section = "ABUSEIPDB"
        key = getattr(ctx.config, "abuseipdb_api_key", None)
        if not key:
            res.add_section(section, ["Skipped: no API key configured (config.abuseipdb_api_key)."])
            raw["abuseipdb"] = {"skipped": True}
            return None
        url = ABUSE_URL.format(ip=urllib.parse.quote(ip_text, safe=""), days=days)
        try:
            data = ctx.http.get_json(
                url, timeout=15.0, headers={"Key": str(key), "Accept": "application/json"}
            )
            info = parse_abuseipdb(data)
        except Exception as exc:  # noqa: BLE001
            status = getattr(exc, "status", None)
            if status in {401, 403}:
                res.error("AbuseIPDB: authentication failed (check config.abuseipdb_api_key)")
            elif status == 429:
                res.error("AbuseIPDB: rate limit or quota exceeded (HTTP 429)")
            else:
                res.error(f"AbuseIPDB: {exc}")
            res.add_section(section, ["Lookup failed — see errors."])
            raw["abuseipdb"] = {"error": str(exc)}
            return None

        lines = [f"Source :: AbuseIPDB API v2 (keyed; lookback {days} days)"]
        score = info["score"]
        lines.append(
            "Abuse confidence score :: " + (f"{score}/100" if score is not None else "(not reported)")
        )
        if info["total_reports"] is not None or info["distinct_users"] is not None:
            total = info["total_reports"] if info["total_reports"] is not None else "n/a"
            users = info["distinct_users"] if info["distinct_users"] is not None else "n/a"
            lines.append(f"Reports :: total {total} from {users} distinct users")
        if info["last_reported"]:
            lines.append(f"Last reported :: {info['last_reported']}")
        if info["usage_type"]:
            lines.append(f"Usage type :: {info['usage_type']}")
        if info["isp"]:
            lines.append(f"ISP :: {info['isp']}")
        if info["domain"]:
            lines.append(f"Domain :: {info['domain']}")
        if info["country"]:
            lines.append(f"Country :: {info['country']}")
        for label, value in (
            ("Tor exit", info["is_tor"]),
            ("Whitelisted", info["is_whitelisted"]),
            ("Public", info["is_public"]),
        ):
            if value is not None:
                lines.append(f"{label} :: {'yes' if value else 'no'}")
        res.add_section("ABUSEIPDB", lines)

        if info["isp"]:
            _add_finding(
                res, seen, "org", info["isp"], "AbuseIPDB", confidence="medium",
                detail="ISP reported by AbuseIPDB",
            )
        if info["domain"]:
            try:
                domain = util.normalize_domain(info["domain"])
            except ValueError:
                domain = ""
            if domain:
                _add_finding(
                    res, seen, "domain", domain, "AbuseIPDB", confidence="low",
                    detail="ISP domain reported by AbuseIPDB",
                )
        raw["abuseipdb"] = {
            "score": score,
            "total_reports": info["total_reports"],
            "distinct_users": info["distinct_users"],
            "last_reported": info["last_reported"],
            "is_tor": info["is_tor"],
            "is_whitelisted": info["is_whitelisted"],
        }
        return info

    def _virustotal(
        self,
        ctx: ModuleContext,
        ip_text: str,
        res: ModuleResult,
        seen: set[tuple[str, str, str]],
        raw: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Query VirusTotal when keyed, otherwise record a skip note (not an error)."""
        section = "VIRUSTOTAL"
        key = getattr(ctx.config, "virustotal_api_key", None)
        if not key:
            res.add_section(section, ["Skipped: no API key configured (config.virustotal_api_key)."])
            raw["virustotal"] = {"skipped": True}
            return None
        url = VIRUSTOTAL_URL.format(ip=urllib.parse.quote(ip_text, safe=":"))
        try:
            data = ctx.http.get_json(
                url, timeout=20.0, headers={"x-apikey": str(key), "Accept": "application/json"}
            )
            info = parse_virustotal(data)
        except Exception as exc:  # noqa: BLE001
            status = getattr(exc, "status", None)
            if status == 404:
                res.add_section(section, ["Not found in VirusTotal (HTTP 404)."])
                raw["virustotal"] = {"status": 404}
                return None
            if status in {401, 403}:
                res.error("VirusTotal: authentication failed (check config.virustotal_api_key)")
            elif status == 429:
                res.error("VirusTotal: rate limit or quota exceeded (HTTP 429)")
            else:
                res.error(f"VirusTotal: {exc}")
            res.add_section(section, ["Lookup failed — see errors."])
            raw["virustotal"] = {"error": str(exc)}
            return None

        lines = ["Source :: VirusTotal API v3 (keyed; vendor detections are not proof of compromise)"]
        stats = ", ".join(
            f"{name}={info[info_key] if info[info_key] is not None else 'n/a'}"
            for name, info_key in (
                ("malicious", "malicious"),
                ("suspicious", "suspicious"),
                ("harmless", "harmless"),
                ("undetected", "undetected"),
                ("timeout", "timeout"),
            )
        )
        lines.append(f"Last analysis stats :: {stats}")
        if info["reputation"] is not None:
            lines.append(f"Reputation :: {info['reputation']}")
        if info["malicious_votes"] is not None or info["harmless_votes"] is not None:
            lines.append(
                "Community votes :: "
                f"malicious={info['malicious_votes'] if info['malicious_votes'] is not None else 'n/a'}, "
                f"harmless={info['harmless_votes'] if info['harmless_votes'] is not None else 'n/a'}"
            )
        for label, key_name in (
            ("AS owner", "as_owner"),
            ("ASN", "asn"),
            ("Network", "network"),
            ("Country", "country"),
            ("RIR", "rir"),
            ("Last analysis", "last_analysis"),
            ("Last modification", "last_modification"),
        ):
            if info[key_name]:
                lines.append(f"{label} :: {info[key_name]}")
        if info["tags"]:
            lines.append("Tags :: " + ", ".join(info["tags"][:20]))
        res.add_section(section, lines)

        if info["asn"]:
            _add_finding(
                res, seen, "asn", info["asn"], "VirusTotal", confidence="medium",
                detail=f"ASN reported by VirusTotal for {ip_text}",
            )
        if info["as_owner"]:
            _add_finding(
                res, seen, "org", info["as_owner"], "VirusTotal", confidence="medium",
                detail="AS owner reported by VirusTotal",
            )
        if info["network"]:
            try:
                network = str(ipaddress.ip_network(info["network"], strict=False))
            except ValueError:
                network = ""
            if network:
                _add_finding(
                    res, seen, "cidr", network, "VirusTotal", confidence="medium",
                    detail="network reported by VirusTotal",
                )
        raw["virustotal"] = {
            "malicious": info["malicious"],
            "suspicious": info["suspicious"],
            "harmless": info["harmless"],
            "undetected": info["undetected"],
            "reputation": info["reputation"],
            "as_owner": info["as_owner"],
            "asn": info["asn"],
            "network": info["network"],
            "country": info["country"],
            "tags": info["tags"][:20],
            "last_analysis": info["last_analysis"],
        }
        return info


MODULE = IPModule()
