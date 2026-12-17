"""Shared DNS-over-HTTPS helpers for modules (Google + Cloudflare fallback)."""
from __future__ import annotations

import urllib.parse
from typing import Any

RESOLVERS = (
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
)


def resolve(
    http: Any,
    name: str,
    rtype: str = "A",
    *,
    timeout: float = 10.0,
    resolvers: tuple[str, ...] = RESOLVERS,
) -> list[dict[str, Any]]:
    """Resolve ``name``/``rtype`` via DoH; returns answer records.

    Raises the last exception when every resolver fails.
    """
    last_exc: Exception | None = None
    for base in resolvers:
        url = f"{base}?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
        try:
            data = http.get_json(url, timeout=timeout, headers={"Accept": "application/dns-json"})
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            continue
        if isinstance(data, dict):
            return list(data.get("Answer") or [])
        last_exc = ValueError(f"unexpected DoH response from {base}")
    raise last_exc or RuntimeError("DNS resolution failed")


def resolve_values(http: Any, name: str, rtype: str = "A", **kwargs: Any) -> list[str]:
    """Return the ``data`` fields of a DoH lookup."""
    answers = resolve(http, name, rtype, **kwargs)
    out: list[str] = []
    for answer in answers:
        data = answer.get("data")
        if data and str(data) not in out:
            out.append(str(data))
    return out


def txt_records(http: Any, name: str, **kwargs: Any) -> list[str]:
    """Fetch and unquote TXT records."""
    return [v.strip('"') for v in resolve_values(http, name, "TXT", **kwargs)]


def mx_hosts(http: Any, domain: str, **kwargs: Any) -> list[str]:
    """Return MX hostnames sorted by preference."""
    try:
        answers = resolve(http, domain, "MX", **kwargs)
    except Exception:
        return []
    parsed: list[tuple[int, str]] = []
    for answer in answers:
        data = str(answer.get("data", "")).split()
        if len(data) == 2:
            try:
                pref = int(data[0])
            except ValueError:
                pref = 0
            parsed.append((pref, data[1].rstrip(".")))
    return [host for _, host in sorted(parsed)]


def spf_record(http: Any, domain: str, **kwargs: Any) -> str:
    """Return the first SPF TXT record, or an empty string."""
    try:
        for value in txt_records(http, domain, **kwargs):
            if value.lower().startswith("v=spf1"):
                return value
    except Exception:
        pass
    return ""


def dmarc_record(http: Any, domain: str, **kwargs: Any) -> str:
    """Return the DMARC TXT record for ``_dmarc.<domain>``, or ''."""
    try:
        for value in txt_records(http, "_dmarc." + domain, **kwargs):
            if value.lower().startswith("v=dmarc1"):
                return value
    except Exception:
        pass
    return ""
