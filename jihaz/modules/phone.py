"""PHONE module: offline validation and metadata enrichment with phonenumbers.

All parsing/formatting is done locally with Google's libphonenumber metadata
(the ``phonenumbers`` package). No network lookup is performed. Carrier,
geographic area, line type and timezones come from static number-allocation
metadata, so they are explicitly labelled approximate: they do not prove the
current subscriber, carrier or location (number portability, roaming and
recycled numbers).
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any

from .. import util
from .base import ModuleContext, ModuleResult, OSINTModule

try:  # pragma: no cover - exercised only when the optional dependency is missing
    import phonenumbers
    from phonenumbers import carrier as pn_carrier
    from phonenumbers import geocoder as pn_geocoder
    from phonenumbers import timezone as pn_timezone
except ImportError:  # pragma: no cover
    phonenumbers = None  # type: ignore[assignment]
    pn_carrier = pn_geocoder = pn_timezone = None  # type: ignore[assignment]

_LINE_TYPE_NAMES = (
    "FIXED_LINE", "MOBILE", "FIXED_LINE_OR_MOBILE", "TOLL_FREE", "PREMIUM_RATE", "SHARED_COST",
    "VOIP", "PERSONAL_NUMBER", "PAGER", "UAN", "VOICEMAIL", "UNKNOWN",
)
_LINE_TYPE_LABELS = {
    "FIXED_LINE": "Fixed line",
    "MOBILE": "Mobile",
    "FIXED_LINE_OR_MOBILE": "Fixed line or mobile (metadata is ambiguous)",
    "TOLL_FREE": "Toll free",
    "PREMIUM_RATE": "Premium rate",
    "SHARED_COST": "Shared cost",
    "VOIP": "VoIP",
    "PERSONAL_NUMBER": "Personal number",
    "PAGER": "Pager",
    "UAN": "Universal access number",
    "VOICEMAIL": "Voicemail",
    "UNKNOWN": "Unknown / not determined",
}
_LANGUAGE_RE = re.compile(r"^[a-z]{2,3}(?:-[a-z]{2,4})?$")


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


def normalize_region(value: Any) -> str:
    """Validate an ISO 3166-1 alpha-2 default region (e.g. US, GB); '' when absent."""
    if value is None:
        return ""
    text = util.strip_ansi(str(value)).strip().upper()
    if not text:
        return ""
    supported = getattr(phonenumbers, "SUPPORTED_REGIONS", frozenset()) if phonenumbers else frozenset()
    if text not in supported:
        raise ValueError(
            f"invalid default region {value!r}; use an ISO 3166-1 alpha-2 code such as US, GB or DE"
        )
    return text


def normalize_language(value: Any) -> str:
    """Validate the two-letter language code used for descriptions (default 'en')."""
    if value is None:
        return "en"
    text = util.strip_ansi(str(value)).strip().lower().replace("_", "-")
    if not text:
        return "en"
    if not _LANGUAGE_RE.fullmatch(text):
        raise ValueError(f"invalid language code {value!r}; use a code such as en, de or pt-BR")
    return text


def parse_phone_number(target: str, region: str = "") -> Any:
    """Parse with ``phonenumbers.parse``; raise ValueError with a clear message."""
    if phonenumbers is None:
        raise ValueError("phonenumbers is not installed (install it with 'pip install phonenumbers')")
    try:
        return phonenumbers.parse(target, region or None)
    except phonenumbers.NumberParseException as exc:
        raise ValueError(f"cannot parse phone number: {exc}") from exc


def line_type_name(number: Any) -> str:
    """Return a human-readable line type from phonenumbers metadata."""
    if phonenumbers is None:
        return "unavailable"
    try:
        number_type = phonenumbers.number_type(number)
    except Exception:  # noqa: BLE001 - defensive
        return "Unknown / not determined"
    for name in _LINE_TYPE_NAMES:
        if getattr(phonenumbers.PhoneNumberType, name, None) == number_type:
            return _LINE_TYPE_LABELS[name]
    return f"Unrecognised line type ({number_type})"


def phone_pivot_links(e164: str, national: str) -> list[str]:
    """Build URL-encoded manual pivot links (none of them are queried here)."""
    digits = re.sub(r"\D", "", e164)
    encoded_e164 = urllib.parse.quote(f'"{e164}"', safe="")
    encoded_national = urllib.parse.quote(f'"{national}"', safe="")
    return [
        f"Google (quoted E.164): https://www.google.com/search?q={encoded_e164}",
        f"Google (quoted national format): https://www.google.com/search?q={encoded_national}",
        f"DuckDuckGo (quoted E.164): https://html.duckduckgo.com/html/?q={encoded_e164}",
        f"WhatsApp click-to-chat (manual; not queried): https://wa.me/{digits}",
        f"Telegram phone link (manual; not queried): https://t.me/+{digits}",
    ]


class PhoneModule(OSINTModule):
    """Offline phone-number validation, formatting and approximate metadata."""

    key = "phone"
    name = "PHONE INTELLIGENCE"
    description = (
        "Offline phone validation/formatting with libphonenumber metadata: E.164, region, "
        "carrier, line type and timezones (all approximate), plus manual search pivots"
    )
    category = "identity"
    target_label = "PHONE (+E.164)"
    order = 40
    option_help = {
        "region": "ISO 3166-1 alpha-2 default region for numbers without +country code (e.g. US, GB); optional",
        "language": "two-letter language code for region/carrier descriptions (default en)",
    }

    def run(
        self,
        ctx: ModuleContext,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Validate and describe a phone number without any network lookup."""
        opts = options if isinstance(options, dict) else {}
        res = self.result(str(target))
        if phonenumbers is None:
            return res.fail(
                "phonenumbers is not installed; install it with 'pip install phonenumbers' to use the phone module"
            )
        try:
            region = normalize_region(opts.get("region"))
            language = normalize_language(opts.get("language"))
        except ValueError as exc:
            return res.fail(str(exc))
        raw = util.strip_ansi("" if target is None else str(target)).strip()
        if not raw:
            return res.fail("a phone number is required (prefer +E.164, e.g. +14155552671)")
        try:
            number = parse_phone_number(raw, region)
        except ValueError as exc:
            hint = "" if region or raw.startswith("+") else " (number lacks +country code; pass the region option)"
            return res.fail(f"{exc}{hint}")
        res.target = raw
        res.title = f"{self.name}: {raw}"

        e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        international = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        national = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.NATIONAL)
        rfc3966 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.RFC3966)
        valid = bool(phonenumbers.is_valid_number(number))
        possible = bool(phonenumbers.is_possible_number(number))
        region_code = phonenumbers.region_code_for_number(number) or ""
        region_description = ""
        country_name = ""
        carrier_name = ""
        timezones: list[str] = []
        try:
            region_description = pn_geocoder.description_for_number(number, language) or ""
            country_name = pn_geocoder.country_name_for_number(number, language) or ""
            carrier_name = pn_carrier.name_for_number(number, language) or ""
            timezones = [
                zone for zone in pn_timezone.time_zones_for_number(number) if zone and zone != "Etc/Unknown"
            ]
        except Exception:  # noqa: BLE001 - metadata lookups are best effort
            pass
        line_type = line_type_name(number)

        seen: set[tuple[str, str, str]] = set()
        _add_finding(
            res, seen, "phone", e164, "phonenumbers metadata",
            confidence="high" if valid else "low",
            detail=(
                f"valid={str(valid).lower()}; possible={str(possible).lower()}; "
                f"region={region_code or '-'}; line_type={line_type}"
            ),
        )

        sections: dict[str, list[str]] = {}
        sections["NUMBER"] = [
            f"Input: {raw}" + (f" (default region option: {region})" if region else ""),
            f"E.164: {e164}",
            f"International: {international}",
            f"National: {national}",
            f"RFC 3966: {rfc3966}",
            f"Country calling code: +{number.country_code}",
            f"National number: {number.national_number}",
        ]

        validation = [
            "Parsed by phonenumbers: yes",
            f"Possible number (length/prefix check): {'yes' if possible else 'no'}",
            f"Valid number (allocation metadata check): {'yes' if valid else 'no'}",
        ]
        if not valid:
            validation.append(
                "This number is not valid according to libphonenumber metadata; treat all details below as "
                "low confidence. Numbers can also be new, unassigned or test ranges."
            )
        if region:
            validation.append(f"Default region option applied when parsing: {region}")
        sections["VALIDATION"] = validation

        sections["GEOGRAPHY & CARRIER (APPROXIMATE)"] = [
            f"Region code: {region_code or 'not determined'}",
            f"Region description: {region_description or 'not available'}",
            f"Country: {country_name or 'not available'}",
            f"Carrier: {carrier_name or 'not available in phonenumbers metadata'}",
            "These values come from static libphonenumber number-allocation metadata, not from a live "
            "carrier or subscriber lookup.",
            "Number portability, roaming and recycled numbers mean the current carrier, region and "
            "subscriber may differ; treat them as approximate context only.",
        ]
        sections["LINE TYPE"] = [
            f"Line type: {line_type}",
            "Line type is derived from number-allocation metadata (for example mobile vs fixed line) and "
            "may be ambiguous or outdated for ported numbers.",
        ]
        sections["TIMEZONES (APPROXIMATE)"] = (
            [f"Timezone(s) for the number's allocation: {', '.join(timezones)}",
             "Timezones describe where the number range is allocated, not where the subscriber is now."]
            if timezones else
            ["No timezone information available in metadata for this number."]
        )
        sections["PIVOT LINKS (NOT QUERIED)"] = phone_pivot_links(e164, national) + [
            "The links above are manual search/profile shortcuts; this module did not contact them.",
        ]
        for name, lines in sections.items():
            res.add_section(name, lines)
        res.raw = {
            "input": raw,
            "e164": e164,
            "international": international,
            "national": national,
            "rfc3966": rfc3966,
            "country_code": number.country_code,
            "national_number": str(number.national_number),
            "region": region_code,
            "region_description": region_description,
            "country": country_name,
            "carrier": carrier_name,
            "timezones": timezones,
            "line_type": line_type,
            "valid": valid,
            "possible": possible,
            "region_option": region,
            "language": language,
        }
        return res


MODULE = PhoneModule()
