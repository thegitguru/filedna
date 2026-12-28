import hashlib
import io
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna import __version__
from src.filedna.analyzers.checks import entropy, hashes, identify
from src.filedna.decoders import compare_files, export_html_report, inspect
from src.filedna.imaging import photo


class TestForensicAccuracy(unittest.TestCase):
    def test_hashes_exact_for_empty_and_binary_inputs(self):
        for payload in (b"", b"\x00", b"\xff" * 64, bytes(range(256))):
            res = hashes(payload, ("md5", "sha1", "sha256", "blake2b"))
            self.assertEqual(res["md5"], hashlib.md5(payload).hexdigest())
            self.assertEqual(res["sha1"], hashlib.sha1(payload).hexdigest())
            self.assertEqual(res["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(res["blake2b"], hashlib.blake2b(payload).hexdigest())

    def test_shared_prefix_tail_difference_not_marked_identical(self):
        prefix = b"A" * 1024
        file_a = prefix + b"\x01"
        file_b = prefix + b"\x02"
        diff = compare_files(file_a, "a.bin", file_b, "b.bin")
        self.assertFalse(diff["byte_diff"]["identical"])
        self.assertEqual(diff["byte_diff"]["total_differing_bytes"], 1)
        self.assertEqual(diff["byte_diff"]["first_differences"][0]["offset"], 1024)
        self.assertEqual(diff["byte_diff"]["first_differences"][0]["a"], "01")
        self.assertEqual(diff["byte_diff"]["first_differences"][0]["b"], "02")

    def test_entropy_accuracy_for_known_distributions(self):
        self.assertEqual(entropy(b""), 0.0)
        self.assertEqual(entropy(b"Z" * 512), 0.0)
        # Equal mix of two distinct byte values => exactly 1.0 bit/byte
        self.assertAlmostEqual(entropy(b"\x00\x01" * 256), 1.0, places=4)
        # Equal mix of 16 distinct byte values => exactly 4.0 bits/byte
        self.assertAlmostEqual(entropy(bytes(range(16)) * 64), 4.0, places=4)
        # Equal mix of all 256 byte values => exactly 8.0 bits/byte
        self.assertAlmostEqual(entropy(bytes(range(256)) * 8), 8.0, places=4)

    def test_benign_text_not_elevated_by_unavailable_yara_rules(self):
        rep = inspect(b"Harmless meeting notes from Q4.\n", "notes.txt", rules_dir=ROOT / "rules", isolate=False)
        self.assertEqual(rep["Summary"]["counts"]["high"], 0)
        self.assertEqual(rep["Summary"]["counts"]["medium"], 0)
        self.assertEqual(rep["Summary"]["counts"]["low"], 0)
        self.assertEqual(rep["Summary"]["overall_risk"], "none")
        self.assertIn(rep["Coverage"]["status"], ("Complete", "Partial"))

    def test_benign_zip_has_no_traversal_or_executable_findings(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("readme.txt", b"hello archive")
            zf.writestr("docs/summary.txt", b"benign text")
        rep = inspect(buf.getvalue(), "clean.zip", isolate=False)
        titles = " ".join(f["title"].lower() for f in rep["Observations"])
        self.assertNotIn("traversal", titles)
        self.assertNotIn("executable", titles)

    def test_corrupted_zip_handled_gracefully(self):
        bad_zip = b"PK\x03\x04" + b"\x00" * 12 + b"\xff\xfe\xfd"
        rep = inspect(bad_zip, "corrupt.zip", isolate=False)
        self.assertIn("Overview", rep)
        self.assertIn("Hashes", rep)

    def test_synthetic_jpeg_with_exif_metadata_extraction(self):
        from PIL import Image

        img = Image.new("RGB", (64, 48), color=(100, 150, 200))
        exif = img.getexif()
        exif[271] = "TestCam"       # Make
        exif[272] = "Model-X1"      # Model
        exif[305] = "FileDNA Test"  # Software
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif.tobytes())
        raw = buf.getvalue()

        self.assertIn("jpeg", identify(raw)[0].lower())
        rep = inspect(raw, "camera.jpg", isolate=False)
        blob = str(rep)
        self.assertTrue("TestCam" in blob or "Model-X1" in blob, "Expected EXIF Make/Model in report")

    def test_photo_views_preserve_dimensions_and_detect_pixel_change(self):
        from PIL import Image

        img = Image.new("RGB", (48, 32), color=(40, 80, 120))
        buf1 = io.BytesIO()
        img.save(buf1, format="PNG")
        png1 = buf1.getvalue()

        img.putpixel((24, 16), (255, 0, 0))
        buf2 = io.BytesIO()
        img.save(buf2, format="PNG")
        png2 = buf2.getvalue()

        for mode in ("original", "edges", "Red", "Green", "Blue", "bitplane"):
            out_bytes, _ = photo.view(png1, mode=mode)
            rendered = Image.open(io.BytesIO(out_bytes))
            self.assertEqual(rendered.size, (48, 32), f"Unexpected size for mode={mode}")

        orig1, _ = photo.view(png1, mode="original")
        orig2, _ = photo.view(png2, mode="original")
        self.assertNotEqual(orig1, orig2)

    def test_html_report_contains_version_coverage_digest_and_confidence(self):
        data = b"Deterministic report test payload."
        rep = inspect(data, "artifact.txt", rules_dir=ROOT / "rules", isolate=False)
        html_out = export_html_report(rep)
        self.assertIn(f"v{__version__}", html_out)
        self.assertIn(rep["Hashes"]["sha256"], html_out)
        self.assertIn("Analysis Coverage:", html_out)
        self.assertIn("Generated (UTC):", html_out)
        for label in ("Verified", "Observed", "Heuristic", "Inconclusive", "Unavailable"):
            self.assertIn(label, html_out)


if __name__ == "__main__":
    unittest.main()
