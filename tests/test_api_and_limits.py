import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.filedna.core.http_common import (
    MAX_UPLOAD,
    VERCEL_MAX_UPLOAD,
    capabilities,
    fetch_https,
    parse_multipart_compare,
    validate_content_length,
)


class TestHttpCommon(unittest.TestCase):
    def test_capabilities_local_and_cloud(self):
        local = capabilities(local_mode=True)
        self.assertEqual(local["mode"], "local")
        self.assertEqual(local["max_upload_bytes"], MAX_UPLOAD)
        self.assertTrue(local["folder_scan"])
        self.assertTrue(local["yara_write"])

        cloud = capabilities(local_mode=False)
        self.assertEqual(cloud["mode"], "cloud")
        self.assertEqual(cloud["max_upload_bytes"], VERCEL_MAX_UPLOAD)
        self.assertFalse(cloud["folder_scan"])
        self.assertFalse(cloud["yara_write"])

    def test_validate_content_length(self):
        validate_content_length(1024, max_bytes=VERCEL_MAX_UPLOAD)
        with self.assertRaises(ValueError):
            validate_content_length(VERCEL_MAX_UPLOAD + 1, max_bytes=VERCEL_MAX_UPLOAD)

    def test_parse_multipart_compare(self):
        ct = "multipart/form-data; boundary=abc"
        body = (
            b'--abc\r\nContent-Disposition: form-data; name="file_a"; filename="a.bin"\r\n\r\n'
            b"\x00\x01\r\n"
            b'--abc\r\nContent-Disposition: form-data; name="file_b"; filename="b.bin"\r\n\r\n'
            b"\x02\x03\r\n--abc--\r\n"
        )
        (na, da), (nb, db) = parse_multipart_compare(ct, body)
        self.assertEqual((na, da), ("a.bin", b"\x00\x01"))
        self.assertEqual((nb, db), ("b.bin", b"\x02\x03"))

    def test_api_index_import_and_rules_dir(self):
        sys.path.insert(0, str(ROOT))
        import api.index as idx
        self.assertTrue((idx.ROOT / "rules").is_dir())
        self.assertTrue(hasattr(idx, "handler"))

    def test_api_index_route_path_rewrite(self):
        import api.index as idx

        class Dummy:
            path = "/api/index.py?__path=/api/rules"

        self.assertEqual(idx.handler._route_path(Dummy()), "/api/rules")
        Dummy.path = "/api/index.py?__path=/web/css/styles.css"
        self.assertEqual(idx.handler._route_path(Dummy()), "/web/css/styles.css")
        Dummy.path = "/api/rules?t=123"
        self.assertEqual(idx.handler._route_path(Dummy()), "/api/rules")

    def test_fetch_https_blocks_ssrf_and_invalid_schemes(self):
        with self.assertRaises(ValueError):
            fetch_https("http://example.com/file.png")
        with self.assertRaises(ValueError):
            fetch_https("https://user:pass@example.com/file.png")
        with self.assertRaises(ValueError):
            fetch_https("https://127.0.0.1/secret")
        with self.assertRaises(ValueError):
            fetch_https("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
