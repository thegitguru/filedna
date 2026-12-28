import base64
import json
import os
import re
import secrets
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

try:
    from .. import __version__
    from ..analyzers.checks import _parse_yara_rules_text
    from ..core.http_common import (
        MAX_SCAN_DEPTH,
        MAX_SCAN_FILE_SIZE,
        MAX_SCAN_FILES,
        MAX_SCAN_TOTAL_BYTES,
        MAX_UPLOAD,
        fetch_https,
        parse_multipart_compare,
        resolve_scan_folder,
        safe_name,
        validate_content_length,
        validate_extraction,
    )
    from ..decoders import compare_files, export_html_report, inspect
except ImportError:
    from src.filedna import __version__
    from src.filedna.analyzers.checks import _parse_yara_rules_text
    from src.filedna.core.http_common import (
        MAX_SCAN_DEPTH,
        MAX_SCAN_FILE_SIZE,
        MAX_SCAN_FILES,
        MAX_SCAN_TOTAL_BYTES,
        MAX_UPLOAD,
        fetch_https,
        parse_multipart_compare,
        resolve_scan_folder,
        safe_name,
        validate_content_length,
        validate_extraction,
    )
    from src.filedna.decoders import compare_files, export_html_report, inspect

MAX = MAX_UPLOAD


def save_yara_rule(rules_dir, name, content):
    if not isinstance(name, str) or not name or "/" in name or "\\" in name:
        raise ValueError("Rule name must be a filename, not a path.")
    if not isinstance(content, str) or len(content.encode("utf-8")) > 1024 * 1024:
        raise ValueError("Rule content must be text no larger than 1 MiB.")
    if re.search(r"(?im)^\s*include\s+", content):
        raise ValueError("YARA include directives are not allowed.")
    try:
        import yara
    except ImportError:
        try:
            parsed_rules = _parse_yara_rules_text(content)
        except (ValueError, re.error) as exc:
            raise ValueError("Invalid YARA rule syntax.") from exc
        if not parsed_rules:
            raise ValueError("Rule content does not contain a valid YARA rule.")
    else:
        try:
            yara.compile(source=content, includes=False)
        except yara.Error as exc:
            raise ValueError(f"Invalid YARA syntax: {exc}") from exc

    rules_dir = Path(rules_dir)
    if rules_dir.is_symlink():
        raise ValueError("Rules directory must not be a symbolic link.")
    rules_dir.mkdir(exist_ok=True)
    rules_dir = rules_dir.resolve()
    filename = safe_name(name)
    if Path(filename).suffix.lower() not in (".yar", ".yara"):
        raise ValueError("Rule filename must end in .yar or .yara.")
    target = rules_dir / filename
    if target.is_symlink() or target.resolve().parent != rules_dir:
        raise ValueError("Invalid rule filename.")

    temp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=rules_dir, delete=False) as temp:
            temp.write(content)
            temp_path = Path(temp.name)
        temp_path.replace(target)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return filename


def server(host=None, port=None):
    bind_host = host if host is not None else os.environ.get("FILEDNA_HOST", "127.0.0.1")
    bind_port = port if port is not None else int(os.environ.get("FILEDNA_PORT", "0"))
    token = secrets.token_hex(32)
    page = (
        (Path(__file__).resolve().parent.parent / "dashboard.html")
        .read_text(encoding="utf8")
        .replace("__TOKEN__", token)
        .replace("__VERSION__", __version__)
        .replace("__MAX_UPLOAD__", str(MAX_UPLOAD))
        .replace("__MAX_UPLOAD_LABEL__", f"{MAX_UPLOAD // (1024 ** 2)} MiB")
        .replace("__LOCAL_MODE__", "true")
        .encode()
    )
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
                "default-src 'none'; connect-src 'self' https:; img-src 'self' blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; manifest-src 'self'; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'",
            )
            if mime == "image/png":
                self.send_header("X-Note", self.note.encode("ascii", "replace").decode())
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/health":
                return self.reply(json.dumps({"status": "ok", "version": __version__}).encode())
            if self.headers.get("Host") != self.server.host:
                return self.send_error(404)
            if path in ("/favicon.svg", "/favicon.ico"):
                return self.reply((Path(__file__).resolve().parent.parent / "web" / "favicon.svg").read_bytes(), mime="image/svg+xml")
            if path == "/manifest.json":
                return self.reply((Path(__file__).resolve().parent.parent / "manifest.json").read_bytes(), mime="application/json")
            if path == "/sw.js":
                return self.reply((Path(__file__).resolve().parent.parent / "sw.js").read_bytes(), mime="application/javascript")
            if path == "/web/css/styles.css":
                return self.reply((Path(__file__).resolve().parent.parent / "web" / "css" / "styles.css").read_bytes(), mime="text/css")
            if path == "/web/js/app.js":
                return self.reply((Path(__file__).resolve().parent.parent / "web" / "js" / "app.js").read_bytes(), mime="application/javascript")
            if re.fullmatch(r"/web/js/[A-Za-z0-9_.-]+\.js", path):
                js_dir = (Path(__file__).resolve().parent.parent / "web" / "js").resolve()
                target = (js_dir / path.rsplit("/", 1)[-1]).resolve()
                if target.parent == js_dir and target.is_file() and not target.is_symlink():
                    return self.reply(target.read_bytes(), mime="application/javascript")
                return self.send_error(404)
            if path == "/web/workers/search.worker.js":
                return self.reply((Path(__file__).resolve().parent.parent / "web" / "workers" / "search.worker.js").read_bytes(), mime="application/javascript")
            if path == "/web/workers/entropy.worker.js":
                return self.reply((Path(__file__).resolve().parent.parent / "web" / "workers" / "entropy.worker.js").read_bytes(), mime="application/javascript")
            if re.fullmatch(r"/examples/[A-Za-z0-9_.-]+", path):
                ex_dir = (Path(__file__).resolve().parent.parent.parent.parent / "examples").resolve()
                target = (ex_dir / path.rsplit("/", 1)[-1]).resolve()
                if target.parent == ex_dir and target.is_file() and not target.is_symlink():
                    return self.reply(target.read_bytes(), mime="application/octet-stream")
                return self.send_error(404)
            if path == "/api/rules":
                rules_dir = Path(__file__).resolve().parent.parent.parent / "rules"
                resolved_rules_dir = rules_dir.resolve()
                items = []
                if rules_dir.is_dir():
                    for p in sorted(rules_dir.glob("*.yar*")):
                        if p.is_symlink() or not p.is_file() or p.resolve().parent != resolved_rules_dir:
                            continue
                        items.append({"name": p.name, "content": p.read_text(encoding="utf-8", errors="replace")})
                return self.reply(json.dumps({"rules": items}).encode())
            if path != "/":
                return self.send_error(404)
            self.reply(page, mime="text/html")

        def _drain_small_body(self, limit=65536):
            try:
                cl = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return
            if 0 < cl <= limit:
                self.rfile.read(cl)

        def do_POST(self):
            if (
                self.headers.get("Host") != self.server.host
                or self.headers.get("Origin") != "http://" + self.server.host
                or self.headers.get("X-FileDNA") != token
            ):
                self._drain_small_body()
                return self.send_error(403)
            path = urlsplit(self.path).path
            if path not in ("/api", "/api/extract", "/api/compare", "/api/scan-folder", "/api/export-html", "/api/rules", "/api/fetch-url"):
                self._drain_small_body()
                return self.send_error(404)
            try:
                length = int(self.headers["Content-Length"])
                validate_content_length(length)
                with lock:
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

                    if path == "/api/scan-folder":
                        payload = json.loads(raw.decode("utf-8"))
                        folder = resolve_scan_folder(payload.get("path"))
                        results = []
                        total_bytes = 0
                        truncated = False
                        stop_scan = False
                        for dirpath, dirnames, filenames in os.walk(folder, followlinks=False):
                            current = Path(dirpath)
                            depth = len(current.relative_to(folder).parts)
                            if depth >= MAX_SCAN_DEPTH and dirnames:
                                truncated = True
                            dirnames[:] = sorted(
                                name for name in dirnames
                                if depth < MAX_SCAN_DEPTH and not (current / name).is_symlink()
                            )
                            for filename in sorted(filenames):
                                p = current / filename
                                if p.is_symlink() or not p.is_file():
                                    continue
                                resolved = p.resolve()
                                if not resolved.is_relative_to(folder):
                                    continue
                                size = p.stat().st_size
                                if size > MAX_SCAN_FILE_SIZE:
                                    truncated = True
                                    continue
                                if len(results) >= MAX_SCAN_FILES or total_bytes + size > MAX_SCAN_TOTAL_BYTES:
                                    truncated = True
                                    stop_scan = True
                                    break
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
                                total_bytes += size
                            if stop_scan:
                                break
                        return self.reply(json.dumps({
                            "folder": str(folder),
                            "files": results,
                            "truncated": truncated,
                        }).encode())

                    if self.path == "/api/fetch-url":
                        payload = json.loads(raw.decode("utf-8"))
                        url = payload.get("url", "")
                        fetched, ct = fetch_https(url)
                        return self.reply(fetched, mime=ct)

                    if path == "/api/rules":
                        payload = json.loads(raw.decode("utf-8"))
                        rules_dir = Path(__file__).resolve().parent.parent.parent / "rules"
                        rname = save_yara_rule(
                            rules_dir,
                            payload.get("name", "custom.yar"),
                            payload.get("content", ""),
                        )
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
                        try:
                            from ..imaging import photo
                        except ImportError:
                            from src.filedna.imaging import photo
                        png, self.note = photo.view(raw, **json.loads(self.headers["X-Photo"]))
                        return self.reply(png, mime="image/png")

                    result = inspect(raw, unquote(self.headers.get("X-Name", "file"))[:512], isolate=True)
                    body = json.dumps(result).encode()
            except Exception as exc:  # noqa: BLE001 - top-level HTTP boundary returns JSON error
                return self.reply(json.dumps({"error": str(exc)}).encode(), 400)
            self.reply(body)

    http = ThreadingHTTPServer((bind_host, bind_port), Handler)
    display_host = "127.0.0.1" if bind_host in ("0.0.0.0", "::") else bind_host
    http.host = f"{display_host}:{http.server_port}"
    return http


def re_safe_name(name):
    return safe_name(name)


def launch(host=None, port=None, no_browser=False):
    skip_browser = no_browser or os.environ.get("FILEDNA_NO_BROWSER", "").lower() in ("1", "true", "yes")
    with server(host=host, port=port) as http:
        url = "http://" + http.host + "/"
        print("FileDNA v" + __version__ + " running at", url, "- Ctrl+C to stop", flush=True)
        if not skip_browser:
            webbrowser.open(url)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
