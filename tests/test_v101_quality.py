import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna import __version__
from src.filedna.core.http_common import capabilities
from src.filedna.decoders import inspect


class TestV101Quality(unittest.TestCase):
    def test_version_synchronized_across_sources(self):
        self.assertEqual(__version__, "1.0.3")
        self.assertEqual(capabilities(local_mode=True)["version"], __version__)
        self.assertEqual(capabilities(local_mode=False)["version"], __version__)
        cff = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
        self.assertIn(f'version: "{__version__}"', cff)

    def test_all_nine_locales_are_complete(self):
        loc_dir = ROOT / "src" / "filedna" / "web" / "locales"
        langs = ["en", "es", "fr", "de", "pt", "hi", "ja", "zh", "ru"]
        en = json.loads((loc_dir / "en.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(en), 55)
        for lang in langs:
            path = loc_dir / f"{lang}.json"
            self.assertTrue(path.is_file(), f"Missing locale {lang}.json")
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(set(data.keys()), set(en.keys()), f"Key mismatch in {lang}.json")
            for k, v in data.items():
                self.assertTrue(isinstance(v, str) and v.strip(), f"Empty translation {lang}.{k}")

    def test_light_mode_only_enforced(self):
        css = (ROOT / "src" / "filedna" / "web" / "css" / "styles.css").read_text(encoding="utf-8")
        html = (ROOT / "src" / "filedna" / "dashboard.html").read_text(encoding="utf-8")
        manifest = json.loads((ROOT / "src" / "filedna" / "manifest.json").read_text(encoding="utf-8"))
        for forbidden in ("prefers-color-scheme: dark", "prefers-color-scheme:dark", 'data-theme="dark"', "themeSel", "#0b0f17"):
            self.assertNotIn(forbidden, css, f"Found {forbidden} in styles.css")
            self.assertNotIn(forbidden, html, f"Found {forbidden} in dashboard.html")
        self.assertIn("color-scheme: light", css)
        self.assertEqual(manifest["background_color"].upper(), "#FFFFFF")
        self.assertEqual(manifest["theme_color"].upper(), "#FFFFFF")

    def test_coverage_separated_from_file_risk(self):
        rep = inspect(b"benign sample text\n", "benign.txt", rules_dir=ROOT / "rules", isolate=False)
        self.assertIn("Coverage", rep)
        self.assertIn(rep["Coverage"]["status"], ("Complete", "Partial"))
        self.assertIn("filedna_version", rep["Overview"])
        self.assertIn("generated_utc", rep["Overview"])
        # Skipped YARA rules must never appear as file risk findings
        for obs in rep["Observations"]:
            self.assertNotIn("YARA scan limited", obs.get("title", ""))


if __name__ == "__main__":
    unittest.main()
