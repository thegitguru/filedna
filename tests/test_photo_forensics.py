import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.imaging import photo


class TestPhotoForensics(unittest.TestCase):
    def setUp(self):
        from PIL import Image

        img = Image.new("RGB", (64, 64))
        for y in range(64):
            for x in range(64):
                img.putpixel((x, y), (x * 4 % 256, y * 4 % 256, (x + y) * 2 % 256))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        self.png_bytes = buf.getvalue()

    def test_describe_returns_digest(self):
        desc = photo.describe(self.png_bytes)
        self.assertIn("Photo digest", desc)

    def test_view_modes_return_valid_png(self):
        for mode in ("original", "ela", "noise", "edges", "bitplane", "histogram"):
            out, note = photo.view(self.png_bytes, mode=mode)
            self.assertTrue(out.startswith(b"\x89PNG\r\n\x1a\n"), f"Mode {mode} did not return PNG")
            self.assertIsInstance(note, str)
            self.assertTrue(len(note) > 0)


if __name__ == "__main__":
    unittest.main()
