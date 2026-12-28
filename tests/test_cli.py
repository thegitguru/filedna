import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna import __version__
from src.filedna.cli import analyze_file, create_baseline, main, verify_baseline


class TestCli(unittest.TestCase):
    def test_cli_analyze_json_and_html(self):
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "sample.txt"
            sample.write_bytes(b"FileDNA CLI test https://example.com\n")
            html_out = Path(td) / "report.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["analyze", str(sample), "--json", "--html", str(html_out)])
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["Overview"]["filedna_version"], __version__)
            self.assertIn("Coverage", payload)
            self.assertTrue(html_out.is_file())
            self.assertIn("Analysis Confidence System", html_out.read_text(encoding="utf-8"))

    def test_cli_baseline_and_verify(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            (folder / "a.txt").write_bytes(b"alpha")
            (folder / "b.txt").write_bytes(b"beta")
            bl = create_baseline(folder)
            self.assertEqual(len(bl["files"]), 2)
            res_ok = verify_baseline(folder, bl)
            self.assertTrue(res_ok["ok"])

            (folder / "b.txt").write_bytes(b"beta-modified")
            (folder / "c.txt").write_bytes(b"gamma")
            res_bad = verify_baseline(folder, bl)
            self.assertFalse(res_bad["ok"])
            self.assertEqual(res_bad["modified"], ["b.txt"])
            self.assertEqual(res_bad["added"], ["c.txt"])

    def test_cli_compare_json(self):
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a.bin"
            b = Path(td) / "b.bin"
            a.write_bytes(b"12345")
            b.write_bytes(b"12346")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["compare", str(a), str(b), "--json"])
            self.assertEqual(code, 0)
            res = json.loads(buf.getvalue())
            self.assertFalse(res["byte_diff"]["identical"])
            self.assertEqual(res["byte_diff"]["total_differing_bytes"], 1)

    def test_analyze_file_helper(self):
        rep = analyze_file(ROOT / "examples" / "sample_artifact.txt")
        self.assertEqual(rep["Overview"]["filename"], "sample_artifact.txt")
        self.assertIn("sha256", rep["Hashes"])


if __name__ == "__main__":
    unittest.main()
