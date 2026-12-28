import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import api.index as api_index
from src.filedna.services import av_scanner


class _MockHandler(api_index.handler):
    """Minimal harness to exercise api.index.handler without opening a socket."""

    def __init__(self, method, path, body=b"", headers=None):
        self.command = method
        self.path = path
        self.headers = headers or {}
        if body and "Content-Length" not in self.headers:
            self.headers["Content-Length"] = str(len(body))
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        self.status_code = None
        self.resp_headers = {}

    def send_response(self, code, message=None):
        self.status_code = code

    def send_header(self, keyword, value):
        self.resp_headers[keyword] = value

    def end_headers(self):
        pass


class TestAvScanner(unittest.TestCase):
    def test_scan_defender_non_windows(self):
        with patch.object(av_scanner.os, "name", "posix"):
            res = av_scanner.scan_defender(b"benign")
            self.assertFalse(res["available"])

    def test_scan_defender_clean_and_threat_mocked(self):
        class _FakeTemp:
            name = "/mock/tmp.bin"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def write(self, data):
                return len(data)

        class _FakePath:
            def __init__(self, *args):
                pass

            def __truediv__(self, other):
                return self

            def exists(self):
                return True

            def unlink(self, missing_ok=True):
                pass

            def __str__(self):
                return "/mock/MpCmdRun.exe"

        with (
            patch.object(av_scanner.os, "name", "nt"),
            patch.object(av_scanner, "Path", _FakePath),
            patch.object(av_scanner.tempfile, "NamedTemporaryFile", return_value=_FakeTemp()),
            patch.object(av_scanner.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="clean", stderr="")),
        ):
            clean = av_scanner.scan_defender(b"benign")
            self.assertTrue(clean["available"])
            self.assertFalse(clean["infected"])

        with (
            patch.object(av_scanner.os, "name", "nt"),
            patch.object(av_scanner, "Path", _FakePath),
            patch.object(av_scanner.tempfile, "NamedTemporaryFile", return_value=_FakeTemp()),
            patch.object(av_scanner.subprocess, "run", return_value=SimpleNamespace(returncode=2, stdout="EICAR", stderr="")),
        ):
            threat = av_scanner.scan_defender(b"test")
            self.assertTrue(threat["available"])
            self.assertTrue(threat["infected"])

    def test_scan_clamav_unavailable_and_mocked(self):
        with patch.object(av_scanner.shutil, "which", return_value=None):
            res = av_scanner.scan_clamav(b"benign")
            self.assertFalse(res["available"])

        with (
            patch.object(av_scanner.shutil, "which", return_value="/usr/bin/clamscan"),
            patch.object(av_scanner.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="OK", stderr="")),
        ):
            clean = av_scanner.scan_clamav(b"benign")
            self.assertTrue(clean["available"])
            self.assertFalse(clean["infected"])

        with (
            patch.object(av_scanner.shutil, "which", return_value="/usr/bin/clamscan"),
            patch.object(av_scanner.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="FOUND", stderr="")),
        ):
            hit = av_scanner.scan_clamav(b"test")
            self.assertTrue(hit["available"])
            self.assertTrue(hit["infected"])

    def test_scan_all_combines_results(self):
        with (
            patch.object(av_scanner, "scan_defender", return_value={"available": True, "infected": False}),
            patch.object(av_scanner, "scan_clamav", return_value={"available": True, "infected": True}),
        ):
            res = av_scanner.scan_all(b"test")
            self.assertTrue(res["infected"])


class TestVercelApiHandler(unittest.TestCase):
    def test_get_assets_and_rules_and_404(self):
        for path, mime in [
            ("/api/index.py?__path=/", "text/html"),
            ("/api/index.py?__path=/manifest.json", "application/json"),
            ("/api/index.py?__path=/sw.js", "application/javascript"),
            ("/api/index.py?__path=/web/css/styles.css", "text/css"),
            ("/api/index.py?__path=/web/js/app.js", "application/javascript"),
            ("/api/index.py?__path=/api/rules", "application/json"),
        ]:
            h = _MockHandler("GET", path)
            h.do_GET()
            self.assertEqual(h.status_code, 200, path)
            self.assertIn(mime, h.resp_headers.get("Content-Type", ""), path)

        h404 = _MockHandler("GET", "/api/index.py?__path=/api/unknown")
        h404.do_GET()
        self.assertEqual(h404.status_code, 404)

    def test_post_restrictions_404_and_inspect(self):
        h_scan = _MockHandler("POST", "/api/index.py?__path=/api/scan-folder", b"{}")
        h_scan.do_POST()
        self.assertEqual(h_scan.status_code, 403)

        h_rules = _MockHandler("POST", "/api/index.py?__path=/api/rules", b"{}")
        h_rules.do_POST()
        self.assertEqual(h_rules.status_code, 403)

        h_404 = _MockHandler("POST", "/api/index.py?__path=/api/nope", b"")
        h_404.do_POST()
        self.assertEqual(h_404.status_code, 404)

        h_ok = _MockHandler("POST", "/api/index.py?__path=/api", b"hello api", {"X-Name": "hello.txt"})
        h_ok.do_POST()
        self.assertEqual(h_ok.status_code, 200)
        data = json.loads(h_ok.wfile.getvalue().decode("utf-8"))
        self.assertIn("sha256", data["Hashes"])
        self.assertIn("Coverage", data)


if __name__ == "__main__":
    unittest.main()
