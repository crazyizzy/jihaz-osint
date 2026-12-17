"""Fixture tests for jihaz.modules.geoint (OpenSky, Nominatim, MMSI/identifier pivots)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import geoint as geoint_module
from jihaz.net import HttpError

ICAO = "abc123"
STATE = [
    ICAO, "TEST123 ", "United States", 1_699_999_990, 1_699_999_995,
    -0.1246, 51.5007, 1000.0, False, 250.0, 90.0, 0.0, None, 1100.0,
    "7700", False, 0,
]
OPENSKY = {"time": 1_700_000_000, "states": [STATE]}

NOMINATIM = {
    "display_name": "Big Ben, Westminster, London, England, United Kingdom",
    "lat": "51.5007",
    "lon": "-0.1246",
    "osm_type": "way",
    "osm_id": 12345,
    "category": "tourism",
    "type": "attraction",
    "address": {
        "road": "Bridge Street",
        "house_number": "1",
        "city": "London",
        "postcode": "SW1A",
        "country": "United Kingdom",
    },
}


class GeoIntFixtureTests(unittest.TestCase):
    def run_module(self, http, target, options=None):
        ctx = make_ctx(http, make_config())
        return geoint_module.MODULE.run(ctx, target, options)

    def test_icao24_opensky_state_vector(self):
        http = FakeHttp(json_routes=[("opensky-network.org/api/states/all", OPENSKY)])
        result = self.run_module(http, "ABC123")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        findings = finding_tuples(result)
        self.assertIn(("aircraft", ICAO, "OpenSky Network"), findings)
        self.assertIn(("aircraft", "TEST123", "OpenSky Network"), findings)
        self.assertIn(("coordinate", "51.50070, -0.12460", "OpenSky Network"), findings)
        self.assertIn(("location", "United States", "OpenSky Network"), findings)
        self.assertIn(("url", f"https://globe.adsbexchange.com/?icao={ICAO}", "geoint pivot"), findings)
        self.assertIn(("url", "https://www.flightaware.com/live/flight/TEST123", "geoint pivot"), findings)
        telemetry = section_text(result, "ADS-B TELEMETRY")
        self.assertIn("Callsign: TEST123", telemetry)
        self.assertIn("Position: 51.50070, -0.12460", telemetry)
        self.assertIn("Origin country: United States", telemetry)
        self.assertIn("Squawk: 7700", telemetry)
        self.assertIn("Position source: 0 (ADS-B)", telemetry)
        self.assertIn("OpenSky state snapshot time: 2023-11-14 22:13:20 UTC", telemetry)
        self.assertIn("10s ago", telemetry)
        self.assertIn("globe.adsbexchange.com/?icao=abc123", section_text(result, "LINKS"))
        call = http.calls_for("opensky-network.org")[0]
        self.assertIn("icao24=abc123", call["url"])

    def test_icao24_without_active_state(self):
        http = FakeHttp(json_routes=[("opensky-network.org/api/states/all", {"time": 1_700_000_000, "states": []})])
        result = self.run_module(http, ICAO)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertIn(("aircraft", ICAO, "geoint (validated ICAO24)"), finding_tuples(result))
        self.assertIn("No active ADS-B broadcast", section_text(result, "ADS-B TELEMETRY"))
        self.assertNotIn(("coordinate", "51.50070, -0.12460", "OpenSky Network"), finding_tuples(result))

    def test_opensky_failure_is_partial(self):
        http = FakeHttp(json_routes=[("opensky-network.org/api/states/all", HttpError("HTTP 429", status=429))])
        result = self.run_module(http, ICAO)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("OpenSky" in error for error in result.errors))
        self.assertIn(("aircraft", ICAO, "geoint (validated ICAO24)"), finding_tuples(result))
        self.assertIn("OpenSky lookup failed", section_text(result, "ADS-B TELEMETRY"))

    def test_coordinates_reverse_geocoding(self):
        http = FakeHttp(json_routes=[("nominatim.openstreetmap.org/reverse", NOMINATIM)])
        result = self.run_module(http, "51.5007,-0.1246")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        findings = finding_tuples(result)
        self.assertIn(("coordinate", "51.500700, -0.124600", "geoint (validated input)"), findings)
        self.assertIn(("location", "Big Ben, Westminster, London, England, United Kingdom",
                       "Nominatim (OpenStreetMap)"), findings)
        self.assertIn(("url", "https://www.openstreetmap.org/way/12345", "Nominatim (OpenStreetMap)"), findings)
        self.assertIn(("url", "https://www.openstreetmap.org/?mlat=51.500700&mlon=-0.124600"
                                "#map=16/51.500700/-0.124600", "geoint pivot"), findings)
        self.assertIn(("url", "https://www.google.com/maps/search/?api=1&query=51.500700,-0.124600",
                       "geoint pivot"), findings)
        geocode = section_text(result, "REVERSE GEOCODING")
        self.assertIn("Display name: Big Ben, Westminster, London, England, United Kingdom", geocode)
        self.assertIn("Address: 1 Bridge Street, London, SW1A, United Kingdom", geocode)
        self.assertIn("OSM object: way/12345", geocode)
        self.assertIn("OSM category/type: tourism/attraction", geocode)
        call = http.calls_for("nominatim.openstreetmap.org")[0]
        self.assertIn("lat=51.5007", call["url"])
        self.assertIn("lon=-0.1246", call["url"])
        self.assertIn("addressdetails=1", call["url"])

    def test_coordinates_survive_nominatim_failure(self):
        http = FakeHttp(json_routes=[("nominatim.openstreetmap.org/reverse", HttpError("HTTP 503", status=503))])
        result = self.run_module(http, "51.5007,-0.1246")
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("Nominatim reverse geocode" in error for error in result.errors))
        findings = finding_tuples(result)
        self.assertIn(("coordinate", "51.500700, -0.124600", "geoint (validated input)"), findings)
        self.assertIn(("url", "https://www.google.com/maps/search/?api=1&query=51.500700,-0.124600",
                       "geoint pivot"), findings)
        self.assertIn("Reverse geocoding failed", section_text(result, "REVERSE GEOCODING"))

    def test_invalid_coordinates_fail(self):
        for target in ("91,0", "0,181", "abc,def", "51.5,", ",51.5"):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target)
                self.assertEqual(result.status, "failed")
                self.assertEqual(result.findings, [])

    def test_mmsi_and_identifier_targets_are_offline(self):
        http = FakeHttp()
        vessel = self.run_module(http, "232003489")
        self.assertEqual(vessel.status, "ok")
        self.assertEqual(http.calls, [])
        findings = finding_tuples(vessel)
        self.assertIn(("vessel", "232003489", "geoint (validated MMSI)"), findings)
        self.assertIn(("url", "https://www.marinetraffic.com/en/ais/details/ships/mmsi:232003489",
                       "geoint pivot"), findings)
        self.assertIn("ship station", section_text(vessel, "VESSEL"))

        ident = self.run_module(http, "N12345")
        self.assertEqual(ident.status, "ok")
        self.assertEqual(http.calls, [])
        findings = finding_tuples(ident)
        self.assertIn(("aircraft", "N12345", "geoint (validated identifier)"), findings)
        self.assertIn(("url", "https://www.flightaware.com/live/flight/N12345", "geoint pivot"), findings)
        self.assertIn(("url", "https://globe.adsbexchange.com/?reg=N12345", "geoint pivot"), findings)
        low = [f for f in ident.findings if f.etype == "aircraft"][0]
        self.assertEqual(low.confidence, "low")

    def test_unrecognized_target_fails(self):
        for target in ("", "this-is-way-too-long", "a/b", "12345678"):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_pure_parsers(self):
        parsed = geoint_module.parse_state_vector(STATE)
        self.assertEqual(parsed["icao24"], ICAO)
        self.assertEqual(parsed["callsign"], "TEST123")
        self.assertEqual(parsed["lat"], 51.5007)
        self.assertEqual(parsed["lon"], -0.1246)
        self.assertEqual(parsed["squawk"], "7700")
        self.assertFalse(parsed["on_ground"])
        self.assertEqual(parsed["position_source"], 0)
        self.assertIsNone(geoint_module.parse_state_vector(["too", "short"]))
        self.assertIsNone(geoint_module.parse_state_vector(["", "x", "y", 0, 0, 0, 0]))
        states, reference = geoint_module.parse_opensky(OPENSKY, "ABC123")
        self.assertEqual(len(states), 1)
        self.assertEqual(reference, 1_700_000_000)
        self.assertEqual(geoint_module.parse_opensky({"states": None, "time": 1}, ICAO), ([], 1.0))
        self.assertEqual(geoint_module.parse_opensky(OPENSKY, "ffffff")[0], [])
        with self.assertRaises(ValueError):
            geoint_module.parse_opensky(["not", "a", "dict"], ICAO)
        with self.assertRaises(ValueError):
            geoint_module.parse_opensky({"states": "nope"}, ICAO)
        geo = geoint_module.parse_nominatim(NOMINATIM)
        self.assertEqual(geo["osm_type"], "way")
        self.assertEqual(geo["address"]["city"], "London")
        with self.assertRaises(ValueError):
            geoint_module.parse_nominatim({"error": "Unable to geocode"})
        with self.assertRaises(ValueError):
            geoint_module.parse_nominatim("not a dict")
        self.assertEqual(
            geoint_module.format_address({"house_number": "1", "road": "Bridge Street", "city": "London"}),
            "1 Bridge Street, London",
        )
        self.assertIn("ship station", geoint_module.classify_mmsi("232003489"))
        self.assertIn("SAR aircraft", geoint_module.classify_mmsi("111123456"))
        self.assertNotIn("ship", geoint_module.classify_mmsi("123"))
        links = geoint_module.identifier_links("n12345")
        self.assertTrue(any("N12345" in link for _, link in links))
        self.assertEqual(len(geoint_module.vessel_links("232003489")), 2)


if __name__ == "__main__":
    unittest.main()
