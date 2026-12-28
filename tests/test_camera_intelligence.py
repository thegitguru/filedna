import io
import json
import math
import sys
import unittest
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.decoders import inspect
from src.filedna.imaging.devices import lookup_commercial_name
from src.filedna.imaging.engines import detect_engines
from src.filedna.imaging.intelligence import (
    build_camera_intelligence,
    decode_exif_bytes,
    format_aperture,
    format_flash,
    format_focal_length,
    format_shutter_speed,
    safe_float,
)


class _ZeroDenom:
    numerator = 1
    denominator = 0


class TestCameraIntelligence(unittest.TestCase):
    def test_offline_device_lookup(self):
        self.assertEqual(lookup_commercial_name("OnePlus", "LE2101"), "OnePlus 9R")
        self.assertEqual(lookup_commercial_name("Apple", "iPhone 15 Pro"), "iPhone 15 Pro")
        self.assertEqual(lookup_commercial_name("Google", "Pixel 8 Pro"), "Google Pixel 8 Pro")
        self.assertEqual(lookup_commercial_name("Nothing", "A142"), "Nothing Phone (2a)")
        self.assertEqual(lookup_commercial_name("Xiaomi", "23127PN0CG"), "Xiaomi 14")
        self.assertEqual(lookup_commercial_name("Realme", "RMX3851"), "Realme GT 6")
        self.assertIsNone(lookup_commercial_name("UnknownMaker", "XYZ-999"))

    def test_detect_engines_reports_booleans(self):
        eng = detect_engines()
        for key in ("pillow", "exiftool", "ffprobe", "exifread", "pillow_heif", "rawpy", "numpy", "opencv", "c2pa"):
            self.assertIn(key, eng)
            self.assertIsInstance(eng[key], bool)
        self.assertTrue(eng["pillow"])

    def test_safe_float_handles_invalid_and_preserves_zero(self):
        self.assertEqual(safe_float(0), 0.0)
        self.assertEqual(safe_float(Fraction(0, 1)), 0.0)
        self.assertIsNone(safe_float(_ZeroDenom()))
        self.assertIsNone(safe_float(math.nan))
        self.assertIsNone(safe_float(math.inf))
        self.assertIsNone(safe_float(None))
        self.assertIsNone(safe_float(True))

    def test_decode_exif_bytes(self):
        self.assertEqual(decode_exif_bytes(b"\x00"), "Not available")
        self.assertEqual(decode_exif_bytes(b"\x00" * 16), "Not available")
        self.assertEqual(decode_exif_bytes(b"ASCII\x00\x00\x00GPS"), "GPS")
        self.assertEqual(decode_exif_bytes(None), "Not available")

    def test_photography_formatters(self):
        self.assertEqual(format_aperture(1.8), "f/1.8")
        self.assertEqual(format_aperture(None), "Not available")
        self.assertEqual(format_focal_length(26), "26.0 mm")
        self.assertEqual(format_shutter_speed(1 / 125), "1/125 s")
        self.assertEqual(format_flash(0), "Did not fire")
        self.assertEqual(format_flash(1), "Fired")

    def test_build_camera_intelligence_and_strict_json(self):
        from PIL import Image

        img = Image.new("RGB", (100, 50), color=(37, 99, 235))
        exif = img.getexif()
        exif[271] = "OnePlus"
        exif[272] = "LE2101"
        exif[305] = "OxygenOS Camera"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif.tobytes())
        raw = buf.getvalue()

        ci = build_camera_intelligence(
            img, raw,
            exif_dict={"Make": "OnePlus", "Model": "LE2101", "FNumber": 1.7, "ExposureTime": 0.01, "FocalLength": 5.5, "ISOSpeedRatings": 200, "Flash": 0},
        )
        self.assertEqual(ci["device"]["commercial_name"], "OnePlus 9R")
        self.assertEqual(ci["device"]["commercial_name_source"], "Inferred")
        self.assertEqual(ci["photography"]["iso"], "ISO 200")
        self.assertEqual(ci["photography"]["aperture"], "f/1.7")
        self.assertEqual(ci["photography"]["shutter_speed"], "1/100 s")
        self.assertEqual(ci["photography"]["flash"], "Did not fire")
        self.assertEqual(ci["image_properties"]["aspect_ratio"], "2:1")

        # Strict JSON serialization (no NaN / Infinity allowed)
        rep = inspect(raw, "oneplus.jpg", isolate=False)
        self.assertIn("Camera Intelligence", rep)
        self.assertEqual(rep["Camera Intelligence"]["device"]["commercial_name"], "OnePlus 9R")
        dumped = json.dumps(rep, allow_nan=False)
        self.assertIsInstance(dumped, str)


if __name__ == "__main__":
    unittest.main()
