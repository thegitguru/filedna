import base64
import json
import re
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "filedna"
if str(PKG) not in sys.path:
    sys.path.insert(0, str(PKG))

from src.filedna import __version__
from src.filedna.core.http_common import (
    VERCEL_MAX_UPLOAD,
    fetch_https,
    parse_multipart_compare,
    safe_name,
    validate_content_length,
    validate_extraction,
)
from src.filedna.decoders import compare_files, export_html_report, inspect

TOKEN = "vercel-filedna"
PAGE = (
    (PKG / "dashboard.html")
    .read_text(encoding="utf-8")
    .replace("__TOKEN__", TOKEN)
    .replace("__VERSION__", __version__)
    .replace("__MAX_UPLOAD__", str(VERCEL_MAX_UPLOAD))
    .replace("__MAX_UPLOAD_LABEL__", f"{VERCEL_MAX_UPLOAD // (1024 ** 2)} MiB")
    .replace("__LOCAL_MODE__", "false")
    .encode("utf-8")
)


class handler(BaseHTTPRequestHandler):
    def reply(self, body, status=200, mime="application/json", extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if mime.startswith(("text/", "application/json")) else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; connect-src 'self' https:; img-src 'self' blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; manifest-src 'self'; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'",
        )
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _route_path(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        if qs.get("__path"):
            return qs["__path"][0]
        return parts.path

    def do_GET(self):
        path = self._route_path()
        if path in ("/favicon.svg", "/favicon.ico"):
            return self.reply((PKG / "web" / "favicon.svg").read_bytes(), mime="image/svg+xml")
        if path == "/manifest.json":
            return self.reply((PKG / "manifest.json").read_bytes(), mime="application/json")
        if path == "/sw.js":
            return self.reply((PKG / "sw.js").read_bytes(), mime="application/javascript")
        if path == "/web/css/styles.css":
            return self.reply((PKG / "web" / "css" / "styles.css").read_bytes(), mime="text/css")
        if path == "/web/js/app.js":
            return self.reply((PKG / "web" / "js" / "app.js").read_bytes(), mime="application/javascript")
        if re.fullmatch(r"/web/js/[A-Za-z0-9_.-]+\.js", path):
            js_dir = (PKG / "web" / "js").resolve()
            target = (js_dir / path.rsplit("/", 1)[-1]).resolve()
            if target.parent == js_dir and target.is_file() and not target.is_symlink():
                return self.reply(target.read_bytes(), mime="application/javascript")
            return self.reply(json.dumps({"error": "Not found"}).encode(), 404)
        if path == "/web/workers/search.worker.js":
            return self.reply((PKG / "web" / "workers" / "search.worker.js").read_bytes(), mime="application/javascript")
        if path == "/web/workers/entropy.worker.js":
            return self.reply((PKG / "web" / "workers" / "entropy.worker.js").read_bytes(), mime="application/javascript")
        if re.fullmatch(r"/examples/[A-Za-z0-9_.-]+", path):
            ex_dir = (ROOT / "examples").resolve()
            target = (ex_dir / path.rsplit("/", 1)[-1]).resolve()
            if target.parent == ex_dir and target.is_file() and not target.is_symlink():
                return self.reply(target.read_bytes(), mime="application/octet-stream")
            return self.reply(json.dumps({"error": "Not found"}).encode(), 404)
        if path == "/api/rules":
            rules_dir = ROOT / "rules"
            items = []
            if rules_dir.is_dir():
                resolved_rules_dir = rules_dir.resolve()
                for p in sorted(rules_dir.glob("*.yar*")):
                    if p.is_symlink() or not p.is_file() or p.resolve().parent != resolved_rules_dir:
                        continue
                    items.append({"name": p.name, "content": p.read_text(encoding="utf-8", errors="replace")})
            return self.reply(json.dumps({"rules": items}).encode())
        if path in ("/", "/index.html", "/api/index.py"):
            return self.reply(PAGE, mime="text/html")
        if path.startswith("/api/"):
            return self.reply(json.dumps({"error": "Not found"}).encode(), 404)
        self.reply(PAGE, mime="text/html")

    def do_POST(self):
        path = self._route_path()
        if path not in ("/api", "/api/extract", "/api/compare", "/api/scan-folder", "/api/export-html", "/api/rules", "/api/fetch-url"):
            return self.reply(json.dumps({"error": "Not found"}).encode(), 404)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            validate_content_length(length, max_bytes=VERCEL_MAX_UPLOAD)
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete upload")
            if path == "/api/extract":
                offset = int(self.headers.get("X-Offset", "0"))
                size = int(self.headers.get("X-Size", str(len(raw) - offset)))
                validate_extraction(len(raw), offset, size)
                dl_name = safe_name(unquote(self.headers.get("X-Download-Name", "extracted.bin")))
                return self.reply(
                    raw[offset:offset + size],
                    mime="application/octet-stream",
                    extra_headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
                )
            if path == "/api/compare":
                ct = self.headers.get("Content-Type", "")
                if ct.lower().startswith("multipart/form-data"):
                    (name_a, data_a), (name_b, data_b) = parse_multipart_compare(ct, raw)
                else:
                    payload = json.loads(raw.decode("utf-8"))
                    data_a = base64.b64decode(payload["b64_a"])
                    data_b = base64.b64decode(payload["b64_b"])
                    name_a = payload.get("name_a", "file_a")
                    name_b = payload.get("name_b", "file_b")
                res = compare_files(data_a, name_a, data_b, name_b)
                return self.reply(json.dumps(res).encode())
            if path == "/api/export-html":
                report = json.loads(raw.decode("utf-8"))
                return self.reply(
                    export_html_report(report).encode("utf-8"),
                    mime="text/html",
                    extra_headers={"Content-Disposition": 'attachment; filename="filedna-report.html"'},
                )
            if path == "/api/scan-folder":
                return self.reply(json.dumps({"error": "Folder scanning is only available in local mode."}).encode(), 403)
            if path == "/api/rules":
                return self.reply(json.dumps({"error": "Saving YARA rules is only available in local mode."}).encode(), 403)
            if path == "/api/fetch-url":
                payload = json.loads(raw.decode("utf-8"))
                url = payload.get("url", "")
                fetched, ct = fetch_https(url, max_bytes=VERCEL_MAX_UPLOAD)
                return self.reply(fetched, mime=ct)
            if "X-Photo" in self.headers:
                from src.filedna.imaging import photo
                png, note = photo.view(raw, **json.loads(self.headers["X-Photo"]))
                return self.reply(png, mime="image/png", extra_headers={"X-Note": note.encode("ascii", "replace").decode()})
            result = inspect(raw, unquote(self.headers.get("X-Name", "file"))[:512], rules_dir=ROOT / "rules", isolate=False)
            self.reply(json.dumps(result).encode())
        except Exception as exc:  # noqa: BLE001 - top-level HTTP boundary returns JSON error
            self.reply(json.dumps({"error": str(exc)}).encode(), 400)
