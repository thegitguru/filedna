import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.decoders import compare_files, export_html_report, inspect


class TestDecodersAndReports(unittest.TestCase):
    def test_inspect_text_extracts_indicators_and_hashes(self):
        data = b"Contact admin@example.com via https://example.com/path from 203.0.113.10\n"
        rep = inspect(data, "sample.txt", isolate=False)
        self.assertEqual(rep["Overview"]["filename"], "sample.txt")
        self.assertEqual(rep["Overview"]["bytes"], len(data))
        self.assertIn("sha256", rep["Hashes"])
        self.assertIn("Summary", rep)
        self.assertIn("Observations", rep)
        urls = rep.get("Indicators", {}).get("urls", [])
        self.assertTrue(any("example.com" in u for u in urls))

    def test_inspect_synthetic_png(self):
        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (32, 32), color=(12, 34, 56)).save(buf, format="PNG")
        rep = inspect(buf.getvalue(), "tiny.png", isolate=False)
        self.assertIn("png", rep["Overview"]["detected"].lower())
        self.assertIn("Photo digest", rep)

    def test_compare_files_identical_and_modified(self):
        a = b"Hello FileDNA world!"
        same = compare_files(a, "a.txt", a, "a_copy.txt")
        self.assertTrue(same["byte_diff"]["identical"])
        self.assertEqual(same["byte_diff"]["total_differing_bytes"], 0)
        self.assertEqual(same["byte_diff"]["size_delta"], 0)

        b = b"Hello FileDNA World!!"
        diff = compare_files(a, "a.txt", b, "b.txt")
        self.assertFalse(diff["byte_diff"]["identical"])
        self.assertEqual(diff["byte_diff"]["size_delta"], 1)
        self.assertGreaterEqual(diff["byte_diff"]["total_differing_bytes"], 2)
        self.assertTrue(all("section" in m and "status" in m for m in diff["metadata_diff"]))

    def test_export_html_report_escapes_untrusted_content(self):
        rep = inspect(b"plain text", "<script>alert(1)</script>.txt", isolate=False)
        html_out = export_html_report(rep)
        self.assertIn("<!doctype html", html_out.lower())
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("Analysis Confidence System", html_out)
        for label in ("Verified", "Observed", "Heuristic", "Inconclusive", "Unavailable"):
            self.assertIn(label, html_out)


if __name__ == "__main__":
    unittest.main()
