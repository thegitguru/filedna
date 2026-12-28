import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.analyzers.checks import (
    _parse_yara_rules_text,
    entropy,
    hashes,
    identify,
)
from src.filedna.core.http_common import safe_name, validate_extraction


class TestCoreChecks(unittest.TestCase):
    def test_identify_common_magic_bytes(self):
        cases = [
            (b"MZ\x90\x00" + b"\x00" * 64, "PE"),
            (b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16, "ELF"),
            (b"%PDF-1.7\n%test\n", "PDF"),
            (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "PNG"),
            (b"\xff\xd8\xff\xe0\x00\x10JFIF", "JPEG"),
            (b"GIF89a\x01\x00\x01\x00", "GIF"),
            (b"PK\x03\x04" + b"\x00" * 26, "ZIP"),
            (b"SQLite format 3\x00" + b"\x00" * 84, "SQLite"),
        ]
        for payload, expected_substr in cases:
            detected = identify(payload)[0]
            self.assertIn(expected_substr.lower(), detected.lower(), f"Expected {expected_substr} for {payload[:8]!r}, got {detected!r}")

    def test_hashes_match_hashlib(self):
        data = b"FileDNA deterministic test vector 12345"
        res = hashes(data, ("md5", "sha1", "sha256"))
        self.assertEqual(res["md5"], hashlib.md5(data).hexdigest())
        self.assertEqual(res["sha1"], hashlib.sha1(data).hexdigest())
        self.assertEqual(res["sha256"], hashlib.sha256(data).hexdigest())

    def test_entropy_bounds_and_exact_values(self):
        self.assertEqual(entropy(b""), 0.0)
        self.assertEqual(entropy(b"\x00" * 1024), 0.0)
        self.assertAlmostEqual(entropy(bytes(range(256)) * 4), 8.0, places=4)

    def test_safe_name_sanitizes_paths(self):
        self.assertEqual(safe_name("../../evil.exe"), ".._.._evil.exe")
        self.assertNotIn("/", safe_name("a/b/c.bin"))
        self.assertNotIn("\\", safe_name("a\\b\\c.bin"))
        self.assertTrue(len(safe_name("a" * 500)) <= 120)

    def test_validate_extraction_ranges(self):
        self.assertEqual(validate_extraction(100, 10, 20), 30)
        self.assertEqual(validate_extraction(100, 0, 100), 100)
        with self.assertRaises(ValueError):
            validate_extraction(100, -1, 10)
        with self.assertRaises(ValueError):
            validate_extraction(100, 90, 20)
        with self.assertRaises(ValueError):
            validate_extraction(100, 101, 0)

    def test_yara_fallback_parser(self):
        rule = (
            "rule TestRule {\n"
            "  strings:\n"
            '    $a = "hello"\n'
            "  condition:\n"
            "    any of them\n"
            "}\n"
        )
        parsed = _parse_yara_rules_text(rule)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["name"], "TestRule")

        starter = (ROOT / "rules" / "starter.yar").read_text(encoding="utf-8")
        starter_parsed = _parse_yara_rules_text(starter)
        self.assertEqual(len(starter_parsed), 3)


if __name__ == "__main__":
    unittest.main()
