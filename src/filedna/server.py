import base64
import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from decoders import compare_files, export_html_report, inspect

MAX = 64 * 1024 ** 2


def server():
    token = secrets.token_hex(32)
    page = Path(__file__).with_name("dashboard.html").read_text(encoding="utf8").replace("__TOKEN__", token).encode()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, body, status=200, mime="application/json", extra_headers=None):
            self.send_response(status)
            self.send_header("Content-Type", mime + ("; charset=utf-8" if mime.startswith(("text/", "application/json")) else ""))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; connect-src 'self' https:; img-src blob:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            )
            if mime == "image/png":
                self.send_header("X-Note", self.note.encode("ascii", "replace").decode())
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host") != self.server.host:
                return self.send_error(404)
            if self.path == "/api/rules":
                rules_dir = Path(__file__).with_name("rules")
                items = []
                if rules_dir.is_dir():
                    for p in sorted(rules_dir.glob("*.yar*")):
                        items.append({"name": p.name, "content": p.read_text(encoding="utf-8", errors="replace")})
                return self.reply(json.dumps({"rules": items}).encode())
            if self.path != "/":
                return self.send_error(404)
            self.reply(page, mime="text/html")

        def do_POST(self):
            if (
                self.headers.get("Host") != self.server.host
                or self.headers.get("Origin") != "http://" + self.server.host
                or self.headers.get("X-FileDNA") != token
            ):
                return self.send_error(403)
            if self.path not in ("/api", "/api/extract", "/api/compare", "/api/scan-folder", "/api/export-html", "/api/rules", "/api/fetch-url"):
                return self.send_error(404)
            try:
                length = int(self.headers["Content-Length"])
                if not 0 <= length <= MAX:
                    raise ValueError("Maximum request size is 64 MiB.")
                with lock:
                    raw = self.rfile.read(length)
                    if len(raw) != length:
                        raise ValueError("Incomplete upload")

                    if self.path == "/api/extract":
                        offset = int(self.headers.get("X-Offset", "0"))
                        size = int(self.headers.get("X-Size", str(len(raw) - offset)))
                        if offset < 0 or size < 0 or offset + size > len(raw):
                            raise ValueError("Invalid extraction range.")
                        dl_name = re_safe_name(unquote(self.headers.get("X-Download-Name", "extracted.bin")))
                        return self.reply(
                            raw[offset:offset + size],
                            mime="application/octet-stream",
                            extra_headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
                        )

                    if self.path == "/api/compare":
                        payload = json.loads(raw.decode("utf-8"))
                        data_a = base64.b64decode(payload["b64_a"])
                        data_b = base64.b64decode(payload["b64_b"])
                        res = compare_files(
                            data_a,
                            payload.get("name_a", "file_a"),
                            data_b,
                            payload.get("name_b", "file_b"),
                        )
                        return self.reply(json.dumps(res).encode())

                    if self.path == "/api/scan-folder":
                        payload = json.loads(raw.decode("utf-8"))
                        folder = Path(payload["path"]).expanduser().resolve()
                        if not folder.is_dir():
                            raise ValueError(f"Not a directory: {folder}")
                        results = []
                        for p in sorted(folder.rglob("*")):
                            if p.is_file() and p.stat().st_size <= MAX:
                                rep = inspect(p.read_bytes(), p.name, isolate=False)
                                ov = rep["Overview"]
                                sm = rep["Summary"]
                                results.append({
                                    "filename": p.name,
                                    "relpath": str(p.relative_to(folder)),
                                    "fullpath": str(p),
                                    "detected": ov["detected"],
                                    "bytes": ov["bytes"],
                                    "entropy": ov["entropy"],
                                    "overall_risk": sm["overall_risk"],
                                    "counts": sm["counts"],
                                    "findings_count": sm["total"],
                                })
                                if len(results) >= 500:
                                    break
                        return self.reply(json.dumps({"folder": str(folder), "files": results}).encode())

                    if self.path == "/api/fetch-url":
                        import urllib.request
                        payload = json.loads(raw.decode("utf-8"))
                        url = payload.get("url", "")
                        if not url.startswith("https://"):
                            raise ValueError("Use a public HTTPS URL.")
                        req = urllib.request.Request(url, headers={"User-Agent": "FileDNA/1.0"})
                        with urllib.request.urlopen(req, timeout=20) as resp:
                            fetched = resp.read(MAX + 1)
                            if len(fetched) > MAX:
                                raise ValueError("Over 64 MiB")
                            ct = resp.headers.get("Content-Type", "application/octet-stream")
                        return self.reply(fetched, mime=ct.split(";")[0].strip() or "application/octet-stream")

                    if self.path == "/api/rules":
                        payload = json.loads(raw.decode("utf-8"))
                        rname = re_safe_name(payload.get("name", "custom.yar"))
                        if not rname.endswith((".yar", ".yara")):
                            rname += ".yar"
                        rules_dir = Path(__file__).with_name("rules")
                        rules_dir.mkdir(exist_ok=True)
                        (rules_dir / rname).write_text(payload.get("content", ""), encoding="utf-8")
                        return self.reply(json.dumps({"saved": rname}).encode())

                    if self.path == "/api/export-html":
                        report = json.loads(raw.decode("utf-8"))
                        html_bytes = export_html_report(report).encode("utf-8")
                        return self.reply(
                            html_bytes,
                            mime="text/html",
                            extra_headers={"Content-Disposition": 'attachment; filename="filedna-report.html"'},
                        )

                    if "X-Photo" in self.headers:
                        import photo
                        png, self.note = photo.view(raw, **json.loads(self.headers["X-Photo"]))
                        return self.reply(png, mime="image/png")

                    result = inspect(raw, unquote(self.headers.get("X-Name", "file"))[:512], isolate=True)
                    body = json.dumps(result).encode()
            except Exception as exc:
                return self.reply(json.dumps(dict(error=str(exc))).encode(), 400)
            self.reply(body)

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    http.host = "127.0.0.1:" + str(http.server_port)
    return http


def re_safe_name(name):
    cleaned = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    return cleaned[:120] or "extracted.bin"


def launch():
    with server() as http:
        url = "http://" + http.host + "/"
        print("FileDNA running at", url, "- Ctrl+C to stop", flush=True)
        webbrowser.open(url)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
