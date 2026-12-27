import base64
import json
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "filedna"
if str(PKG) not in sys.path:
    sys.path.insert(0, str(PKG))

from src.filedna.decoders import compare_files, export_html_report, inspect  # noqa: E402
from src.filedna.server import MAX, re_safe_name  # noqa: E402

TOKEN = "vercel-filedna"
PAGE = (PKG / "dashboard.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN).encode("utf-8")


class handler(BaseHTTPRequestHandler):
    def reply(self, body, status=200, mime="application/json", extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if mime.startswith(("text/", "application/json")) else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/rules":
            rules_dir = ROOT / "rules"
            items = []
            if rules_dir.is_dir():
                for p in sorted(rules_dir.glob("*.yar*")):
                    items.append({"name": p.name, "content": p.read_text(encoding="utf-8", errors="replace")})
            return self.reply(json.dumps({"rules": items}).encode())
        self.reply(PAGE, mime="text/html")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= MAX:
                raise ValueError("Maximum request size is 64 MiB.")
            raw = self.rfile.read(length)
            if self.path == "/api/extract":
                offset = int(self.headers.get("X-Offset", "0"))
                size = int(self.headers.get("X-Size", str(len(raw) - offset)))
                dl_name = re_safe_name(unquote(self.headers.get("X-Download-Name", "extracted.bin")))
                return self.reply(
                    raw[offset:offset + size],
                    mime="application/octet-stream",
                    extra_headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
                )
            if self.path == "/api/compare":
                payload = json.loads(raw.decode("utf-8"))
                res = compare_files(
                    base64.b64decode(payload["b64_a"]),
                    payload.get("name_a", "file_a"),
                    base64.b64decode(payload["b64_b"]),
                    payload.get("name_b", "file_b"),
                )
                return self.reply(json.dumps(res).encode())
            if self.path == "/api/export-html":
                report = json.loads(raw.decode("utf-8"))
                return self.reply(
                    export_html_report(report).encode("utf-8"),
                    mime="text/html",
                    extra_headers={"Content-Disposition": 'attachment; filename="filedna-report.html"'},
                )
            if self.path == "/api/fetch-url":
                payload = json.loads(raw.decode("utf-8"))
                url = payload.get("url", "")
                if not url.startswith("https://"):
                    raise ValueError("Use a public HTTPS URL.")
                req = urllib.request.Request(url, headers={"User-Agent": "FileDNA/1.0"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    fetched = resp.read(MAX + 1)
                    ct = resp.headers.get("Content-Type", "application/octet-stream")
                return self.reply(fetched, mime=ct.split(";")[0].strip() or "application/octet-stream")
            if "X-Photo" in self.headers:
                from src.filedna import photo
                png, note = photo.view(raw, **json.loads(self.headers["X-Photo"]))
                return self.reply(png, mime="image/png", extra_headers={"X-Note": note.encode("ascii", "replace").decode()})
            result = inspect(raw, unquote(self.headers.get("X-Name", "file"))[:512], rules_dir=ROOT / "rules", isolate=False)
            self.reply(json.dumps(result).encode())
        except Exception as exc:
            self.reply(json.dumps({"error": str(exc)}).encode(), 400)
