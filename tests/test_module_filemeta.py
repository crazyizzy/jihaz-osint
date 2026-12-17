"""Fixture tests for jihaz.modules.filemeta (temp files; exiftool mocked, no network)."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import filemeta as filemeta_module

CONTENT = b"hello jihaz\n"


class FileMetaFixtureTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.path = self.tmp / "sample.txt"
        self.path.write_bytes(CONTENT)
        self.http = FakeHttp()
        self.config = make_config()

    def run_module(self, target, options=None, metadata=(None, "missing")):
        ctx = make_ctx(self.http, self.config)
        with mock.patch("jihaz.modules.filemeta.exiftool_metadata", return_value=metadata) as exiftool:
            result = filemeta_module.MODULE.run(ctx, target, options)
        self.exiftool = exiftool
        return result

    def test_hashes_and_type_without_exiftool(self):
        result = self.run_module(str(self.path))
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(self.http.calls, [])
        resolved = str(self.path.resolve())
        findings = finding_tuples(result)
        self.assertIn(("file", resolved, "local filesystem (read-only)"), findings)
        expected_hashes = {
            "md5": hashlib.md5(CONTENT).hexdigest(),
            "sha1": hashlib.sha1(CONTENT).hexdigest(),
            "sha256": hashlib.sha256(CONTENT).hexdigest(),
            "blake2b": hashlib.blake2b(CONTENT).hexdigest(),
        }
        self.assertEqual(result.raw["hashes"], expected_hashes)
        self.assertEqual(result.raw["size_bytes"], len(CONTENT))
        self.assertEqual(result.raw["path"], resolved)
        for digest in expected_hashes.values():
            self.assertIn(("hash", digest, "local file (computed)"), findings)
        hashes = section_text(result, "HASHES")
        self.assertIn(f"MD5: {expected_hashes['md5']}", hashes)
        self.assertIn(f"SHA-256: {expected_hashes['sha256']}", hashes)
        self.assertIn("exiftool was not found on PATH", section_text(result, "METADATA"))
        self.assertIn("Not extracted", section_text(result, "GEOLOCATION"))
        self.assertIn("VirusTotal API key not configured", section_text(result, "VIRUSTOTAL"))
        self.assertNotIn("exiftool", result.raw)
        # No network: without an API key the module must not touch HttpClient.
        self.assertFalse(any("virustotal" in url for url in self.http.urls))

    def test_exiftool_metadata_and_gps(self):
        metadata = {
            "SourceFile": str(self.path),
            "Make": "TestCam",
            "Model": "X1",
            "GPSLatitude": "51 deg 30' 2.52\" N",
            "GPSLongitude": "0 deg 7' 28.56\" W",
            "GPSLatitudeRef": "N",
            "GPSLongitudeRef": "W",
            "City": "London",
            "Country": "United Kingdom",
        }
        result = self.run_module(str(self.path), metadata=(metadata, ""))
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.raw["exiftool"]["Make"], "TestCam")
        findings = finding_tuples(result)
        self.assertIn(("coordinate", "51.500700, -0.124600", "exiftool (embedded GPS metadata)"), findings)
        self.assertIn(("location", "London, United Kingdom", "exiftool (embedded metadata)"), findings)
        self.assertIn(("url", "https://www.openstreetmap.org/?mlat=51.500700&mlon=-0.124600"
                                "#map=16/51.500700/-0.124600", "filemeta (map link)"), findings)
        metadata_section = section_text(result, "METADATA")
        self.assertIn("Make :: TestCam", metadata_section)
        self.assertIn("Model :: X1", metadata_section)
        self.assertNotIn("SourceFile ::", metadata_section)
        geo = section_text(result, "GEOLOCATION")
        self.assertIn("GPS coordinates (decimal): 51.500700, -0.124600", geo)
        self.assertIn("Place metadata: London, United Kingdom", geo)
        self.assertIn("self-asserted", geo)

    def test_exiftool_failure_is_reported_but_hashes_survive(self):
        result = self.run_module(
            str(self.path), metadata=({}, "exiftool exited 1: simulated failure")
        )
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("metadata: exiftool exited 1" in error for error in result.errors))
        self.assertIn("exiftool returned no metadata rows", section_text(result, "METADATA"))
        self.assertIn(("hash", hashlib.sha256(CONTENT).hexdigest(), "local file (computed)"), finding_tuples(result))

    def test_path_option_overrides_target(self):
        result = self.run_module("ignored-target", options={"path": str(self.path)})
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.raw["path"], str(self.path.resolve()))
        # The target label reflects the option path.
        self.assertIn("sample.txt", result.target)

    def test_missing_directory_and_empty_targets_fail(self):
        missing = str(self.tmp / "does-not-exist.bin")
        for target, options in (
            (missing, None),
            (str(self.tmp), None),
            ("", None),
            ("", {"path": missing}),
        ):
            with self.subTest(target=target, options=options):
                result = self.run_module(target, options)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_pure_helpers(self):
        hashes = filemeta_module.hash_file(self.path)
        self.assertEqual(hashes["sha256"], hashlib.sha256(CONTENT).hexdigest())
        family, description = filemeta_module.detect_magic(b"%PDF-1.7\n")
        self.assertEqual(family, "pdf")
        self.assertIn("PDF", description)
        family, _description = filemeta_module.detect_magic(b"\x89PNG\r\n\x1a\n" + b"0" * 8)
        self.assertEqual(family, "png")
        family, _description = filemeta_module.detect_magic(b"")
        self.assertIn(family, {"unknown", "empty", "data"})
        verdict = filemeta_module.extension_check("photo.jpg", "png")
        self.assertTrue(verdict["mismatch"])
        self.assertEqual(
            filemeta_module.extract_gps(
                {"GPSLatitude": 51.5007, "GPSLongitude": 0.1246,
                 "GPSLatitudeRef": "S", "GPSLongitudeRef": "W"}
            ),
            (-51.5007, -0.1246),
        )
        self.assertEqual(
            filemeta_module.extract_gps({"GPSPosition": "51.5007, -0.1246"}),
            (51.5007, -0.1246),
        )
        self.assertIsNone(filemeta_module.extract_gps({"GPSLatitude": "nonsense", "GPSLongitude": "x"}))
        self.assertEqual(filemeta_module.extract_place({"City": "London", "Country": "UK"}), "London, UK")


if __name__ == "__main__":
    unittest.main()
