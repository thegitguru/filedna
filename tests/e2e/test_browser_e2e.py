import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

from src.filedna.services.server import server


@unittest.skipIf(sync_playwright is None, "playwright is not installed")
class TestBrowserE2E(unittest.TestCase):
    def test_light_mode_sample_report_i18n_and_viewports(self):
        srv = server(host="127.0.0.1", port=0)
        url = f"http://{srv.host}/"
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        errors = []
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch()
                ctx = browser.new_context(viewport={"width": 1280, "height": 800}, color_scheme="dark")
                page = ctx.new_page()
                page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: errors.append(str(e)))

                page.goto(url, wait_until="networkidle", timeout=15000)
                page.wait_for_timeout(400)

                # Light-mode-only enforcement even when OS prefers dark
                self.assertEqual(page.evaluate("getComputedStyle(document.documentElement).colorScheme"), "light")
                self.assertEqual(page.evaluate("getComputedStyle(document.querySelector('header')).backgroundColor"), "rgb(255, 255, 255)")
                self.assertIn("v1.0.2", page.locator("#modeBadge").inner_text())

                # Responsive overflow checks
                for w in (320, 768, 1280, 1920):
                    page.set_viewport_size({"width": w, "height": 800})
                    page.wait_for_timeout(60)
                    self.assertTrue(
                        page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"),
                        f"Horizontal overflow detected at {w}px",
                    )

                # Language switcher
                page.locator("#langSel").select_option("hi")
                self.assertIn("फ़ाइल", page.locator("#pick").inner_text())
                page.locator("#langSel").select_option("de")
                self.assertIn("Datei", page.locator("#pick").inner_text())
                page.locator("#langSel").select_option("en")

                # Sample file inspection flow
                page.set_viewport_size({"width": 1280, "height": 800})
                page.locator("#trySample").click()
                page.locator("#report").wait_for(state="visible", timeout=10000)
                self.assertTrue(page.locator("#execSummary").is_visible())

                # Severity filters clickable without errors
                for sev in ("high", "medium", "low", "all"):
                    page.locator(f"#sevFilters button[data-sev='{sev}']").click()

                browser.close()
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(errors, [], f"Browser console/page errors: {errors}")


if __name__ == "__main__":
    unittest.main()
