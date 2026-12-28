import base64
import http.client
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.core import http_common
from src.filedna.decoders import inspect
from src.filedna.imaging import photo
from src.filedna.services.server import save_yara_rule, server


def _post(srv, path, body, headers):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=10)
    hdrs = {"Host": srv.host, "Origin": "http://" + srv.host, **headers}
    conn.request("POST", path, body=body, headers=hdrs)
    r = conn.getresponse()
    data = r.read()
    status = r.status
    resp_hdrs = dict(r.getheaders())
    conn.close()
    return status, resp_hdrs, data


def _get(srv, path, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=10)
    conn.request("GET", path, headers={"Host": host or srv.host})
    r = conn.getresponse()
    data = r.read()
    status = r.status
    resp_hdrs = dict(r.getheaders())
    conn.close()
    return status, resp_hdrs, data


class TestServerAndHttpCoverage(unittest.TestCase):
    def test_all_gallery_samples_inspect_cleanly(self):
        ex_dir = ROOT / "examples"
        for name in ("sample_artifact.txt", "sample.csv", "sample.json", "sample.png", "sample.jpg", "sample.pdf", "sample.zip"):
            p = ex_dir / name
            self.assertTrue(p.is_file(), f"Missing gallery fixture {name}")
            rep = inspect(p.read_bytes(), name, isolate=False)
            self.assertEqual(rep["Overview"]["filename"], name)
            self.assertIn("sha256", rep["Hashes"])
            self.assertIn("Coverage", rep)

    def test_inspect_synthetic_ooxml_rels(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("[Content_Types].xml", b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
            zf.writestr(
                "_rels/.rels",
                b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                b'<Relationship Id="rId1" Target="https://example.com/template.dotm" TargetMode="External"/>'
                b"</Relationships>",
            )
            zf.writestr("word/document.xml", b"<w:document><w:body><w:p><w:r><w:t>Test</w:t></w:r></w:p></w:body></w:document>")
        rep = inspect(buf.getvalue(), "report.docx", isolate=False)
        self.assertIn("Overview", rep)
        self.assertIn("Hashes", rep)

    def test_http_common_edge_cases(self):
        self.assertEqual(http_common.safe_name(""), "extracted.bin")
        self.assertEqual(http_common.safe_name("hello world!.txt"), "hello_world_.txt")
        self.assertEqual(http_common.validate_content_length(0), None)
        with self.assertRaises(ValueError):
            http_common.validate_content_length(-1)
        with self.assertRaises(ValueError):
            http_common.parse_multipart_compare("text/plain", b"not multipart")
        with self.assertRaises(ValueError):
            http_common.parse_multipart_compare(
                "multipart/form-data; boundary=x",
                b'--x\r\nContent-Disposition: form-data; name="file_a"; filename="a"\r\n\r\nhi\r\n--x--\r\n',
            )
        with self.assertRaises(ValueError):
            http_common._resolve_public_address("fe80::1%eth0", 443)
        with self.assertRaises(ValueError):
            http_common._resolve_public_address("10.0.0.1", 443)

        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"FILEDNA_SCAN_ROOTS": td}):
                roots = http_common.allowed_scan_roots()
                self.assertEqual(roots, [Path(td).resolve()])
                self.assertEqual(http_common.resolve_scan_folder(td), Path(td).resolve())
                with self.assertRaises(ValueError):
                    http_common.resolve_scan_folder(str(Path(td).parent))
            with (
                patch.dict(os.environ, {"FILEDNA_SCAN_ROOTS": "relative/path"}),
                self.assertRaises(ValueError),
            ):
                http_common.allowed_scan_roots()

    def test_photo_invalid_mode_and_params(self):
        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (48, 48), color=(90, 120, 150)).save(buf, format="PNG")
        png = buf.getvalue()
        with self.assertRaises(ValueError):
            photo.view(png, mode="does_not_exist")
        out_ela, note_ela = photo.view(png, mode="ela", quality=75, gain=12)
        self.assertTrue(out_ela.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertTrue(len(note_ela) > 0)
        out_adj, _ = photo.view(png, mode="adjust", hue=30, saturation=120, value=110)
        self.assertTrue(out_adj.startswith(b"\x89PNG\r\n\x1a\n"))
        out_st, _ = photo.view(png, mode="stereogram")
        self.assertTrue(out_st.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_save_yara_rule_valid(self):
        with tempfile.TemporaryDirectory() as td:
            rule = 'rule BenignRule {\n  strings:\n    $a = "filedna"\n  condition:\n    any of them\n}\n'
            saved = save_yara_rule(td, "benign.yar", rule)
            self.assertEqual(saved, "benign.yar")
            self.assertTrue((Path(td) / "benign.yar").is_file())

    def test_server_endpoints_end_to_end(self):
        srv = server(host="127.0.0.1", port=0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            st, _, html_bytes = _get(srv, "/")
            self.assertEqual(st, 200)
            token = re.search(r"token:'([0-9a-f]{64})'", html_bytes.decode("utf-8")).group(1)
            auth = {"X-FileDNA": token}

            for path in (
                "/health",
                "/manifest.json",
                "/sw.js",
                "/web/css/styles.css",
                "/web/js/app.js",
                "/web/js/utils.js",
                "/web/workers/search.worker.js",
                "/web/workers/entropy.worker.js",
                "/examples/sample.csv",
                "/api/rules",
            ):
                s, _, body = _get(srv, path)
                self.assertEqual(s, 200, path)
                self.assertTrue(len(body) > 0, path)

            self.assertEqual(_get(srv, "/examples/../../api/index.py")[0], 404)
            self.assertEqual(_get(srv, "/missing")[0], 404)
            self.assertEqual(_get(srv, "/", host="evil.example")[0], 404)

            # POST /api/extract
            s, _, extracted = _post(
                srv, "/api/extract", b"0123456789",
                {**auth, "X-Offset": "2", "X-Size": "4", "X-Download-Name": "slice.bin"},
            )
            self.assertEqual(s, 200)
            self.assertEqual(extracted, b"2345")

            # POST /api/compare (JSON fallback)
            cmp_body = json.dumps({
                "name_a": "a.txt", "b64_a": base64.b64encode(b"abc").decode(),
                "name_b": "b.txt", "b64_b": base64.b64encode(b"abd").decode(),
            }).encode()
            s, _, data = _post(srv, "/api/compare", cmp_body, {**auth, "Content-Type": "application/json"})
            self.assertEqual(s, 200)
            self.assertEqual(json.loads(data)["byte_diff"]["total_differing_bytes"], 1)

            # POST /api/compare (multipart)
            mp = (
                b'--bnd\r\nContent-Disposition: form-data; name="file_a"; filename="a.txt"\r\n\r\nabc\r\n'
                b'--bnd\r\nContent-Disposition: form-data; name="file_b"; filename="b.txt"\r\n\r\nabc\r\n--bnd--\r\n'
            )
            s, _, data = _post(srv, "/api/compare", mp, {**auth, "Content-Type": "multipart/form-data; boundary=bnd"})
            self.assertEqual(s, 200)
            self.assertTrue(json.loads(data)["byte_diff"]["identical"])

            # POST /api/export-html
            rep = inspect(b"export test", "ex.txt", isolate=False)
            s, _, html_out = _post(srv, "/api/export-html", json.dumps(rep).encode(), {**auth, "Content-Type": "application/json"})
            self.assertEqual(s, 200)
            self.assertIn(b"Analysis Confidence System", html_out)

            # POST /api with X-Photo
            from PIL import Image
            buf = io.BytesIO()
            Image.new("RGB", (32, 32), color=(10, 20, 30)).save(buf, format="PNG")
            s, rh, png_out = _post(srv, "/api", buf.getvalue(), {**auth, "X-Photo": json.dumps({"mode": "edges"})})
            self.assertEqual(s, 200)
            self.assertTrue(png_out.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertIn("X-Note", rh)

            # POST /api/scan-folder
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "item.txt").write_bytes(b"scan me")
                with patch.dict(os.environ, {"FILEDNA_SCAN_ROOTS": td}):
                    s, _, scan_out = _post(srv, "/api/scan-folder", json.dumps({"path": td}).encode(), {**auth, "Content-Type": "application/json"})
                    self.assertEqual(s, 200)
                    self.assertEqual(len(json.loads(scan_out)["files"]), 1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
