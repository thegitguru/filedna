import http.client
import io
import json
import re
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.decoders import inspect
from src.filedna.services.server import save_yara_rule, server


class TestRegressionAndSecurity(unittest.TestCase):
    def test_zip_path_traversal_and_executable_flagged(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../../escape.txt", b"payload")
            zf.writestr("dropper.exe", b"MZ\x90\x00" + b"\x00" * 32)
        rep = inspect(buf.getvalue(), "suspicious.zip", isolate=False)
        titles = " ".join(f["title"].lower() for f in rep["Observations"])
        self.assertTrue("traversal" in titles or "path" in titles, f"Expected traversal finding in {titles!r}")
        self.assertTrue("executable" in titles or "exe" in titles, f"Expected executable finding in {titles!r}")

    def test_double_extension_flagged(self):
        rep = inspect(b"MZ\x90\x00" + b"\x00" * 64, "invoice.pdf.exe", isolate=False)
        titles = " ".join(f["title"].lower() for f in rep["Observations"])
        self.assertIn("extension", titles)

    def test_malformed_pdf_does_not_crash(self):
        rep = inspect(b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog", "broken.pdf", isolate=False)
        self.assertIn("Overview", rep)
        self.assertIn("Hashes", rep)

    def test_save_yara_rule_rejects_unsafe_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                save_yara_rule(td, "../evil.yar", 'rule A {\n  strings:\n    $a = "x"\n  condition:\n    any of them\n}\n')
            with self.assertRaises(ValueError):
                save_yara_rule(td, "bad.txt", 'rule A {\n  strings:\n    $a = "x"\n  condition:\n    any of them\n}\n')
            with self.assertRaises(ValueError):
                save_yara_rule(td, "inc.yar", 'include "other.yar"\nrule A { condition: true }\n')

    def test_server_csrf_origin_traversal_and_routes(self):
        srv = server()
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Fetch homepage to extract the per-session CSRF token
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            conn.request("GET", "/", headers={"Host": srv.host})
            r = conn.getresponse()
            html = r.read().decode("utf-8")
            conn.close()
            self.assertEqual(r.status, 200)
            m = re.search(r"token:'([0-9a-f]{64})'", html)
            self.assertIsNotNone(m, "Session token not found in dashboard HTML")
            token = m.group(1)

            # Path traversal via /web/js/ must be rejected
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            conn.request("GET", "/web/js/../../api/index.py", headers={"Host": srv.host})
            r = conn.getresponse()
            r.read()
            conn.close()
            self.assertEqual(r.status, 404)

            # Missing CSRF token -> 403
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            conn.request("POST", "/api", body=b"abc", headers={"Host": srv.host, "Origin": "http://" + srv.host})
            r = conn.getresponse()
            r.read()
            conn.close()
            self.assertEqual(r.status, 403)

            # Wrong Origin -> 403
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            conn.request(
                "POST", "/api", body=b"abc",
                headers={"Host": srv.host, "Origin": "http://evil.example", "X-FileDNA": token},
            )
            r = conn.getresponse()
            r.read()
            conn.close()
            self.assertEqual(r.status, 403)

            # Unknown POST route with valid token -> 404
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            conn.request(
                "POST", "/api/does-not-exist", body=b"",
                headers={"Host": srv.host, "Origin": "http://" + srv.host, "X-FileDNA": token},
            )
            r = conn.getresponse()
            r.read()
            conn.close()
            self.assertEqual(r.status, 404)

            # Valid POST /api -> 200 JSON report
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            conn.request(
                "POST", "/api", body=b"hello regression test",
                headers={
                    "Host": srv.host,
                    "Origin": "http://" + srv.host,
                    "X-FileDNA": token,
                    "X-Name": "test.txt",
                },
            )
            r = conn.getresponse()
            payload = json.loads(r.read().decode("utf-8"))
            conn.close()
            self.assertEqual(r.status, 200)
            self.assertIn("sha256", payload["Hashes"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
