"""Aviation, maritime and coordinate geolocation pivots (passive, public data).

Supports:
* 6-hex ICAO24 -> OpenSky ``states/all`` state-vector lookup (live ADS-B summary);
* ``lat,lon`` -> OSM Nominatim reverse geocoding + map links;
* 9-digit MMSI -> vessel pivot links (no keyless live AIS API is used);
* tail/flight identifiers -> aviation tracking pivot links (no live telemetry).
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from .base import ModuleContext, ModuleResult, OSINTModule
from ..util import strip_ansi, truncate

_ICAO_RE = re.compile(r"^[0-9a-fA-F]{6}$")
_MMSI_RE = re.compile(r"^\d{9}$")
_COORD_RE = re.compile(r"^\s*([+-]?\d{1,3}(?:\.\d+)?)\s*,\s*([+-]?\d{1,3}(?:\.\d+)?)\s*$")
_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,9}$")

NOMINATIM_REVERSE = "https://nominatim.openstreetmap.org/reverse"
OPENSKY_STATES = "https://opensky-network.org/api/states/all"

# Documented OpenSky state-vector field order (index -> name).
STATE_FIELDS = (
    "icao24", "callsign", "origin_country", "time_position", "last_contact",
    "longitude", "latitude", "baro_altitude", "on_ground", "velocity",
    "true_track", "vertical_rate", "sensors", "geo_altitude", "squawk",
    "spi", "position_source",
)
_POSITION_SOURCES = {0: "ADS-B", 1: "ASTERIX", 2: "MLAT", 3: "FLARM"}


# -- small coercion helpers ---------------------------------------------------
def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number and abs(number) != float("inf") else None


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    return None


def _epoch_utc(timestamp: float | None) -> str:
    if timestamp is None:
        return "unknown"
    try:
        moment = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "unknown"
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _format_age(timestamp: float | None, reference: float | None = None) -> str:
    """Human age of a UNIX timestamp relative to the API snapshot time."""
    if timestamp is None:
        return "unknown"
    base = reference if reference is not None else time.time()
    age = base - timestamp
    if age < 0:
        return f"{-age:.0f}s in the future (clock skew?)"
    return f"{age:.0f}s ago"


# -- OpenSky parsing (pure) ---------------------------------------------------
def parse_state_vector(state: Any) -> dict[str, Any] | None:
    """Parse one OpenSky state vector (documented 17-field order) into a labelled dict.

    Shorter vectors (schema drift) are padded with ``None`` as long as the
    core identity/position fields (through latitude) are present.
    """
    if not isinstance(state, (list, tuple)) or len(state) < 7:
        return None
    padded = list(state[: len(STATE_FIELDS)]) + [None] * max(0, len(STATE_FIELDS) - len(state))
    raw = dict(zip(STATE_FIELDS, padded))
    icao = raw.get("icao24")
    if not isinstance(icao, str) or not icao.strip():
        return None
    callsign = raw.get("callsign")
    country = raw.get("origin_country")
    lat = _to_float(raw.get("latitude"))
    lon = _to_float(raw.get("longitude"))
    if lat is not None and not -90.0 <= lat <= 90.0:
        lat = None
    if lon is not None and not -180.0 <= lon <= 180.0:
        lon = None
    squawk = raw.get("squawk")
    sensors = raw.get("sensors")
    return {
        "icao24": icao.strip().lower(),
        "callsign": callsign.strip() if isinstance(callsign, str) else "",
        "origin_country": country.strip() if isinstance(country, str) and country.strip() else "",
        "time_position": _to_float(raw.get("time_position")),
        "last_contact": _to_float(raw.get("last_contact")),
        "lon": lon,
        "lat": lat,
        "baro_altitude": _to_float(raw.get("baro_altitude")),
        "on_ground": _to_bool(raw.get("on_ground")),
        "velocity": _to_float(raw.get("velocity")),
        "true_track": _to_float(raw.get("true_track")),
        "vertical_rate": _to_float(raw.get("vertical_rate")),
        "sensors": sensors if isinstance(sensors, list) else None,
        "geo_altitude": _to_float(raw.get("geo_altitude")),
        "squawk": str(squawk).strip() if isinstance(squawk, (str, int)) and not isinstance(squawk, bool) else None,
        "spi": _to_bool(raw.get("spi")),
        "position_source": _to_int(raw.get("position_source")),
    }


def parse_opensky(payload: Any, icao: str) -> tuple[list[dict[str, Any]], float | None]:
    """Return (matching state vectors, snapshot epoch) for ``icao``.

    Raises ValueError on a malformed response; missing ``states`` (null/empty)
    is a legitimate "no active broadcast" result.
    """
    if not isinstance(payload, dict):
        raise ValueError("unexpected OpenSky response (expected a JSON object)")
    reference = _to_float(payload.get("time"))
    states = payload.get("states")
    if states is None:
        return [], reference
    if not isinstance(states, list):
        raise ValueError("unexpected OpenSky 'states' field")
    if not states:
        return [], reference
    parsed = [item for item in (parse_state_vector(state) for state in states) if item is not None]
    if not parsed:
        raise ValueError("OpenSky state vectors could not be parsed")
    wanted = icao.strip().lower()
    return [item for item in parsed if item["icao24"] == wanted], reference


# -- Nominatim parsing (pure) --------------------------------------------------
def parse_nominatim(payload: Any) -> dict[str, Any]:
    """Parse a Nominatim ``format=jsonv2&addressdetails=1`` response."""
    if not isinstance(payload, dict):
        raise ValueError("unexpected Nominatim response (expected a JSON object)")
    if payload.get("error"):
        raise ValueError(f"Nominatim error: {payload['error']}")
    address_raw = payload.get("address")
    address: dict[str, str] = {}
    if isinstance(address_raw, dict):
        for key, value in address_raw.items():
            if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip():
                address[str(key)] = str(value).strip()
    display_name = payload.get("display_name")
    osm_type = payload.get("osm_type")
    osm_id = payload.get("osm_id")
    return {
        "display_name": display_name.strip() if isinstance(display_name, str) else "",
        "address": address,
        "lat": _to_float(payload.get("lat")),
        "lon": _to_float(payload.get("lon")),
        "osm_type": osm_type if osm_type in ("node", "way", "relation") else None,
        "osm_id": str(osm_id) if isinstance(osm_id, (str, int)) and not isinstance(osm_id, bool) else None,
        "category": payload.get("category") if isinstance(payload.get("category"), str) else "",
        "type": payload.get("type") if isinstance(payload.get("type"), str) else "",
        "boundingbox": payload.get("boundingbox") if isinstance(payload.get("boundingbox"), list) else [],
    }


def format_address(address: dict[str, str]) -> str:
    """Compose a readable address line from Nominatim address components."""
    parts: list[str] = []
    seen: set[str] = set()

    def add(value: Any) -> None:
        text = " ".join(str(value or "").split())
        if text and text.lower() not in seen:
            seen.add(text.lower())
            parts.append(text)

    road = address.get("road") or ""
    number = address.get("house_number") or ""
    if road or number:
        add(f"{number} {road}".strip())
    for key in ("neighbourhood", "suburb", "hamlet", "village", "town", "city",
                "municipality", "county", "state", "postcode", "country"):
        add(address.get(key))
    return ", ".join(parts)


def map_links(lat: float, lon: float) -> list[tuple[str, str]]:
    """Return (label, URL) pairs for OpenStreetMap and Google Maps at ``lat,lon``."""
    lat_text, lon_text = f"{lat:.6f}", f"{lon:.6f}"
    return [
        ("OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat_text}&mlon={lon_text}"
                          f"#map=16/{lat_text}/{lon_text}"),
        ("Google Maps", f"https://www.google.com/maps/search/?api=1&query={lat_text},{lon_text}"),
    ]


# -- maritime / aviation identifier helpers -----------------------------------
def classify_mmsi(mmsi: str) -> str:
    """Heuristically classify a 9-digit MMSI from ITU prefix ranges."""
    if not _MMSI_RE.fullmatch(mmsi):
        return "not a 9-digit MMSI"
    if mmsi.startswith("111"):
        return "SAR aircraft station (ITU 111MIDXXX pattern, heuristic)"
    if mmsi.startswith("00"):
        return "coast station or group (ITU 00MIDXXXX pattern, heuristic)"
    if mmsi.startswith("0"):
        return "coast station (ITU 0MIDXXXXX pattern, heuristic)"
    if mmsi.startswith("99"):
        return "aid to navigation (ITU 99MIDXXXX pattern, heuristic)"
    if mmsi.startswith("98"):
        return "auxiliary craft (ITU 98MIDXXXX pattern, heuristic)"
    if mmsi.startswith("8"):
        return "handheld VHF/DSC (ITU 8MIDXXXXX pattern, heuristic)"
    if "2" <= mmsi[0] <= "7":
        return "ship station (MID-prefixed, heuristic)"
    return "non-standard prefix (heuristic; verify)"


def vessel_links(mmsi: str) -> list[tuple[str, str]]:
    """Public vessel-page pivots for an MMSI (site availability may vary)."""
    return [
        ("MarineTraffic", f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{mmsi}"),
        ("VesselFinder", f"https://www.vesselfinder.com/vessels/details/{mmsi}"),
    ]


def identifier_links(identifier: str) -> list[tuple[str, str]]:
    """Aviation tracking pivots for a tail/registration or flight identifier."""
    ident = identifier.upper()
    encoded = quote(ident, safe="-")
    lowered = quote(ident.lower(), safe="-")
    return [
        ("FlightAware (flight/registration)", f"https://www.flightaware.com/live/flight/{encoded}"),
        ("FlightRadar24 (live identifier)", f"https://www.flightradar24.com/{encoded}"),
        ("FlightRadar24 (flight history)", f"https://www.flightradar24.com/data/flights/{lowered}"),
        ("FlightRadar24 (aircraft, if registration)", f"https://www.flightradar24.com/data/aircraft/{lowered}"),
        ("ADS-B Exchange (if registration)", f"https://globe.adsbexchange.com/?reg={encoded}"),
        ("ADS-B Exchange (if callsign)", f"https://globe.adsbexchange.com/?flight={encoded}"),
    ]


class GeoIntModule(OSINTModule):
    """ICAO24 ADS-B lookup, reverse geocoding and vessel/aircraft pivot links."""

    key = "geoint"
    name = "AVIATION & MARITIME GEOINT"
    description = "OpenSky ICAO24 state lookup, Nominatim reverse geocoding, MMSI and tail/flight pivots."
    category = "specialized"
    target_label = "ICAO24 / TAIL / MMSI / LAT,LON"
    option_help: dict[str, str] = {}
    order = 20

    def run(self, ctx: ModuleContext, target: str, options: dict[str, Any] | None = None) -> ModuleResult:
        raw = strip_ansi(target if target is not None else "").strip()
        res = self.result(raw)
        if not raw:
            return res.fail(
                "target required: 6-hex ICAO24, 9-digit MMSI, 'lat,lon' in decimal degrees, "
                "or a tail/flight identifier"
            )
        if "," in raw:
            return self._coordinates(ctx, res, raw)
        if _ICAO_RE.fullmatch(raw):
            return self._aircraft(ctx, res, raw.lower())
        if _MMSI_RE.fullmatch(raw):
            return self._vessel(res, raw)
        if _IDENT_RE.fullmatch(raw) and re.search(r"[A-Za-z]", raw):
            return self._identifier(res, raw.upper())
        return res.fail(
            "unrecognized target: expected a 6-hex ICAO24, 9-digit MMSI, 'lat,lon' (decimal degrees), "
            "or a tail/flight identifier (letters/digits/hyphen, at most 10 characters)"
        )

    # -- (a) ICAO24 / OpenSky --------------------------------------------------
    def _aircraft(self, ctx: ModuleContext, res: ModuleResult, icao: str) -> None:
        url = f"{OPENSKY_STATES}?icao24={quote(icao, safe='')}"
        state: dict[str, Any] | None = None
        reference: float | None = None
        try:
            payload = ctx.http.get_json(url)
            states, reference = parse_opensky(payload, icao)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"OpenSky: {exc}")
            res.add_section("ADS-B TELEMETRY", [
                f"ICAO24: {icao}",
                f"OpenSky lookup failed: {exc}",
                "No live state could be verified; retry later (the public API is rate-limited).",
            ])
        else:
            if not states:
                res.add_section("ADS-B TELEMETRY", [
                    f"ICAO24: {icao}",
                    "No active ADS-B broadcast (state vector) returned by OpenSky for this ICAO24. The aircraft "
                    "may not be transmitting, may be outside receiver coverage, or the public API may be "
                    "rate-limiting.",
                ])
            else:
                state = states[0]
                res.add_section("ADS-B TELEMETRY", self._telemetry_lines(state, reference))
                detail = "active ADS-B state vector"
                if state["callsign"]:
                    detail += f"; callsign {state['callsign']}"
                res.add_finding("aircraft", icao, "OpenSky Network", confidence="high", detail=detail)
                if state["callsign"]:
                    res.add_finding(
                        "aircraft", state["callsign"], "OpenSky Network", confidence="high",
                        detail=f"callsign reported for ICAO24 {icao}",
                    )
                if state["lat"] is not None and state["lon"] is not None:
                    position_age = _format_age(state["time_position"], reference)
                    res.add_finding(
                        "coordinate", f"{state['lat']:.5f}, {state['lon']:.5f}", "OpenSky Network",
                        confidence="high",
                        detail=f"ADS-B position for ICAO24 {icao}; position age {position_age}",
                    )
                if state["origin_country"]:
                    res.add_finding(
                        "location", state["origin_country"], "OpenSky Network", confidence="medium",
                        detail="origin country as reported by OpenSky (not a live position)",
                    )
        if state is None:
            res.add_finding(
                "aircraft", icao, "geoint (validated ICAO24)", confidence="high",
                detail="6-hex ICAO24; no active OpenSky state retrieved",
            )
        links = [("ADS-B Exchange (ICAO24)", f"https://globe.adsbexchange.com/?icao={quote(icao, safe='')}")]
        if state is not None and state["callsign"]:
            callsign = state["callsign"]
            links.extend([
                ("FlightAware (live by callsign)",
                 f"https://www.flightaware.com/live/flight/{quote(callsign, safe='')}"),
                ("FlightRadar24 (live by callsign)",
                 f"https://www.flightradar24.com/{quote(callsign, safe='')}"),
                ("ADS-B Exchange (callsign)",
                 f"https://globe.adsbexchange.com/?flight={quote(callsign, safe='')}"),
            ])
        for label, link in links:
            res.add_finding("url", link, "geoint pivot", confidence="high", detail=label)
        res.add_section("LINKS", [f"{label}: {link}" for label, link in links])
        return res

    @staticmethod
    def _telemetry_lines(state: dict[str, Any], reference: float | None) -> list[str]:
        lines = [f"ICAO24: {state['icao24']}"]
        if state["callsign"]:
            lines.append(f"Callsign: {state['callsign']}")
        if state["origin_country"]:
            lines.append(f"Origin country: {state['origin_country']}")
        if reference is not None:
            lines.append(f"OpenSky state snapshot time: {_epoch_utc(reference)}")
        if state["lat"] is not None and state["lon"] is not None:
            lines.append(
                f"Position: {state['lat']:.5f}, {state['lon']:.5f} (WGS84) — position age "
                f"{_format_age(state['time_position'], reference)}"
            )
        else:
            lines.append("Position: not reported in this state vector")
        if state["baro_altitude"] is not None:
            feet = state["baro_altitude"] * 3.28084
            lines.append(f"Barometric altitude: {state['baro_altitude']:.0f} m ({feet:,.0f} ft, converted)")
        if state["geo_altitude"] is not None:
            feet = state["geo_altitude"] * 3.28084
            lines.append(f"Geometric altitude: {state['geo_altitude']:.0f} m ({feet:,.0f} ft, converted)")
        if state["on_ground"] is not None:
            lines.append(f"On ground: {'yes' if state['on_ground'] else 'no'}")
        if state["velocity"] is not None:
            speed_kmh = state["velocity"] * 3.6
            lines.append(
                f"Speed: {speed_kmh:.1f} km/h (reported ground velocity {state['velocity']:.1f} m/s, converted)"
            )
        else:
            lines.append("Speed: not reported")
        if state["true_track"] is not None:
            lines.append(f"Heading (true track): {state['true_track']:.1f}°")
        if state["vertical_rate"] is not None:
            lines.append(f"Vertical rate: {state['vertical_rate']:+.1f} m/s")
        if state["squawk"]:
            lines.append(f"Squawk: {state['squawk']}")
        if state["spi"] is not None:
            lines.append(f"SPI (special position identification): {'on' if state['spi'] else 'off'}")
        if state["position_source"] is not None:
            source_label = _POSITION_SOURCES.get(state["position_source"], "unknown code")
            lines.append(f"Position source: {state['position_source']} ({source_label})")
        if state["last_contact"] is not None:
            lines.append(
                f"Last contact: {_format_age(state['last_contact'], reference)} "
                f"({_epoch_utc(state['last_contact'])})"
            )
        else:
            lines.append("Last contact: unknown")
        if state["sensors"]:
            receivers = ", ".join(truncate(sensor, 24) for sensor in state["sensors"][:10])
            lines.append(f"Sensors (receiver IDs): {receivers}")
        return lines

    # -- (b) lat,lon reverse geocoding ----------------------------------------
    def _coordinates(self, ctx: ModuleContext, res: ModuleResult, raw: str) -> ModuleResult:
        match = _COORD_RE.fullmatch(raw)
        if not match:
            return res.fail("invalid coordinate pair: expected 'lat,lon' in decimal degrees, e.g. 51.5007,-0.1246")
        lat, lon = float(match.group(1)), float(match.group(2))
        if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
            return res.fail("coordinate out of range: latitude must be -90..90 and longitude -180..180")
        coordinate = f"{lat:.6f}, {lon:.6f}"
        res.add_section("COORDINATES", [
            f"Latitude: {lat:.6f}",
            f"Longitude: {lon:.6f}",
            "Datum: WGS84 (assumed for operator-supplied decimal degrees)",
        ])
        res.add_finding(
            "coordinate", coordinate, "geoint (validated input)", confidence="high",
            detail="WGS84 decimal degrees from operator target",
        )
        links = map_links(lat, lon)
        for label, link in links:
            res.add_finding("url", link, "geoint pivot", confidence="high", detail=f"{label} map link")

        url = f"{NOMINATIM_REVERSE}?format=jsonv2&lat={lat}&lon={lon}&zoom=18&addressdetails=1"
        user_agent = str(getattr(ctx.config, "user_agent", "") or "Jihaz-OSINT/2.0")
        headers = {"User-Agent": user_agent, "Accept": "application/json"}
        try:
            payload = ctx.http.get_json(url, headers=headers)
            geo = parse_nominatim(payload)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"Nominatim reverse geocode: {exc}")
            res.add_section("REVERSE GEOCODING", [f"Reverse geocoding failed: {exc}"])
            res.add_section("LINKS", [f"{label}: {link}" for label, link in links])
            return res

        address_line = format_address(geo["address"])
        lines = ["Source: OpenStreetMap Nominatim reverse geocoding (zoom 18)"]
        if geo["display_name"]:
            lines.append(f"Display name: {truncate(geo['display_name'], 300)}")
        lines.append(f"Address: {address_line}" if address_line else "Address components: none returned")
        if geo["osm_type"] and geo["osm_id"]:
            lines.append(f"OSM object: {geo['osm_type']}/{geo['osm_id']}")
        if geo["category"] or geo["type"]:
            lines.append(f"OSM category/type: {geo['category'] or '?'}/{geo['type'] or '?'}")
        res.add_section("REVERSE GEOCODING", lines)
        location = geo["display_name"] or address_line
        if location:
            res.add_finding(
                "location", truncate(location, 240), "Nominatim (OpenStreetMap)", confidence="high",
                detail=f"reverse geocode for {coordinate}",
            )
        if geo["osm_type"] and geo["osm_id"]:
            osm_link = (f"https://www.openstreetmap.org/{geo['osm_type']}/"
                        f"{quote(geo['osm_id'], safe='')}")
            res.add_finding(
                "url", osm_link, "Nominatim (OpenStreetMap)", confidence="high",
                detail=f"OSM {geo['osm_type']} feature page",
            )
        res.add_section("LINKS", [f"{label}: {link}" for label, link in links])
        return res

    # -- (c) MMSI --------------------------------------------------------------
    def _vessel(self, res: ModuleResult, mmsi: str) -> ModuleResult:
        vessel_class = classify_mmsi(mmsi)
        links = vessel_links(mmsi)
        res.add_section("VESSEL", [
            f"MMSI: {mmsi}",
            f"Format class (heuristic, ITU prefix ranges): {vessel_class}",
            "Live AIS position: NOT retrieved — no public keyless live-AIS API is used; no AIS API key configured.",
            "Links below open public vessel pages (availability/login walls are outside this tool's control).",
        ])
        res.add_finding(
            "vessel", mmsi, "geoint (validated MMSI)", confidence="high",
            detail=f"9-digit MMSI; {vessel_class}",
        )
        for label, link in links:
            res.add_finding("url", link, "geoint pivot", confidence="high", detail=f"{label} vessel page")
        res.add_section("LINKS", [f"{label}: {link}" for label, link in links])
        return res

    # -- (d) tail / flight identifiers ----------------------------------------
    def _identifier(self, res: ModuleResult, identifier: str) -> ModuleResult:
        links = identifier_links(identifier)
        res.add_section("IDENTIFIER", [
            f"Identifier: {identifier}",
            "Classification: not a 6-hex ICAO24, 9-digit MMSI, or coordinate pair; treated as a "
            "tail/registration or flight identifier.",
            "Live telemetry: NOT retrieved — no keyless live API for this identifier; links are manual pivots.",
        ])
        res.add_finding(
            "aircraft", identifier, "geoint (validated identifier)", confidence="low",
            detail="tail/flight identifier; type not verified; no live telemetry retrieved",
        )
        for label, link in links:
            res.add_finding("url", link, "geoint pivot", confidence="high", detail=label)
        res.add_section("LINKS", [f"{label}: {link}" for label, link in links])
        return res


MODULE = GeoIntModule()
