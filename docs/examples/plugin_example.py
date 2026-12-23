"""Example JIHĀZ plugin: passive DNS-over-HTTPS A-record lookup.

Copy this file into ``~/.config/jihaz/plugins`` (or point
``JIHAZ_PLUGINS_DIR`` at this directory) to load it. Plugins are arbitrary
Python: review the file before loading it. The lookup is public-data only and
uses the injected ``ctx.http`` client, so Tor/rate-limit policy still applies.
"""
from __future__ import annotations

from typing import Any

from jihaz.modules.base import ModuleContext, ModuleResult, OSINTModule
from jihaz.util import normalize_domain

SOURCE = "dns.google (DoH)"


class ExampleDoh(OSINTModule):
    """Resolve A records for a domain through the Google DoH JSON API."""

    key = "example_doh"
    name = "Example DoH Lookup"
    description = "Resolve A records for a domain using DNS-over-HTTPS (passive)."
    category = "infrastructure"
    target_label = "DOMAIN"
    order = 950
    needs_target = True
    option_help = {}

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        result = self.result(target)
        try:
            domain = normalize_domain(target)
        except ValueError as exc:
            return result.fail(f"invalid domain: {exc}")

        try:
            data = ctx.http.get_json(f"https://dns.google/resolve?name={domain}&type=A")
        except Exception as exc:  # noqa: BLE001 - one dead source must not crash the run
            result.error(f"DoH lookup failed: {type(exc).__name__}: {exc}")
            return result

        if not isinstance(data, dict):
            result.error("unexpected DoH response type")
            return result
        if data.get("Status") not in (0, None):
            result.error(f"DoH status {data.get('Status')}: no answers")
            return result

        addresses: list[str] = []
        for answer in data.get("Answer") or []:
            if not isinstance(answer, dict):
                continue
            value = str(answer.get("data", "") or "").strip()
            if answer.get("type") == 1 and value and value not in addresses:
                addresses.append(value)
                result.add_finding("ip", value, SOURCE, confidence="high", detail=f"A record for {domain}")

        result.add_section("A RECORDS", [f"{domain} -> {ip}" for ip in addresses] or ["- none"])
        result.raw = {"provider": SOURCE, "domain": domain, "answer_count": len(addresses)}
        return result


MODULE = ExampleDoh()
