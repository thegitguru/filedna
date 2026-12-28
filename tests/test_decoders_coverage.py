import io
import json
import sqlite3
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.cli import main, scan_folder
from src.filedna.decoders import inspect
from src.filedna.imaging import photo


def _make_wav(sample_rate=8000, samples=160):
    data = b"".join(struct.pack("<h", (i * 100) % 30000) for i in range(samples))
    byte_rate = sample_rate * 2
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF", 36 + len(data), b"WAVE",
        b"fmt ", 16, 1, 1, sample_rate, byte_rate, 2, 16,
        b"data", len(data),
    )
    return header + data


class TestDecoderAndImageCoverage(unittest.TestCase):
    def test_inspect_sqlite_database(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sample.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
            conn.execute("INSERT INTO notes (body) VALUES ('hello forensic world')")
            conn.commit()
            conn.close()
            rep = inspect(db_path.read_bytes(), "sample.db", isolate=False)
            self.assertIn("sqlite", rep["Overview"]["detected"].lower())
            self.assertIn("notes", str(rep))

    def test_inspect_wav_audio(self):
        rep = inspect(_make_wav(), "tone.wav", isolate=False)
        self.assertIn("wav", rep["Overview"]["detected"].lower())

    def test_inspect_eml_and_svg_and_gif_and_bmp(self):
        eml = (
            b"From: sender@example.com\r\n"
            b"To: analyst@example.com\r\n"
            b"Subject: Benign Test Message\r\n"
            b"Date: Mon, 28 Dec 2026 12:00:00 +0000\r\n\r\n"
            b"See https://example.com/report for details.\r\n"
        )
        rep_eml = inspect(eml, "message.eml", isolate=False)
        self.assertEqual(rep_eml["Overview"]["filename"], "message.eml")

        svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="10" height="10"/></svg>'
        rep_svg = inspect(svg, "icon.svg", isolate=False)
        titles = " ".join(f["title"].lower() for f in rep_svg["Observations"])
        self.assertTrue("svg" in titles or "script" in titles, f"Expected SVG/script finding in {titles!r}")

        from PIL import Image

        for fmt, ext in (("GIF", "gif"), ("BMP", "bmp")):
            buf = io.BytesIO()
            Image.new("RGB", (32, 32), color=(20, 120, 220)).save(buf, format=fmt)
            rep = inspect(buf.getvalue(), f"tiny.{ext}", isolate=False)
            self.assertIn(fmt.lower(), rep["Overview"]["detected"].lower())

    def test_photo_extended_modes(self):
        from PIL import Image

        img = Image.new("RGBA", (64, 64), color=(80, 140, 200, 255))
        for x in range(16, 48):
            img.putpixel((x, 24), (240, 40, 60, 128))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        png = buf.getvalue()

        for mode in ("adjust", "hidden", "alpha", "levels", "negative", "gradient", "clone", "ghost", "raw"):
            out, note = photo.view(png, mode=mode)
            self.assertTrue(out.startswith(b"\x89PNG\r\n\x1a\n"), f"Mode {mode} did not return PNG")
            self.assertTrue(len(note) > 0)

    def test_cli_scan_baseline_verify_and_photo(self):
        from PIL import Image

        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td)
            (root / "one.txt").write_bytes(b"first file")
            img_path = root / "pic.png"
            out_png = Path(out_td) / "out.png"
            bl_path = Path(out_td) / "baseline.json"
            Image.new("RGB", (32, 32), color=(50, 100, 150)).save(img_path, format="PNG")

            rows = scan_folder(root)
            self.assertEqual(len(rows), 2)

            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["scan", str(root), "--json"]), 0)
            self.assertEqual(len(json.loads(buf.getvalue())), 2)

            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["baseline", str(root), "-o", str(bl_path)]), 0)
            self.assertTrue(bl_path.is_file())

            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["verify", str(root), str(bl_path)]), 0)

            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["photo", str(img_path), "--mode", "edges", "-o", str(out_png)]), 0)
            self.assertTrue(out_png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))


if __name__ == "__main__":
    unittest.main()
