from email.parser import BytesParser
from email.policy import default as email_policy
import http.client
import ipaddress
import os
import re
import socket
import ssl
from pathlib import Path
from urllib.parse import urljoin, urlsplit

MAX_UPLOAD = 64 * 1024 ** 2
VERCEL_MAX_UPLOAD = 4 * 1024 ** 2
MAX_SCAN_FILES = 500
MAX_SCAN_FILE_SIZE = MAX_UPLOAD
MAX_SCAN_TOTAL_BYTES = 512 * 1024 ** 2
MAX_SCAN_DEPTH = 12
MAX_REDIRECTS = 5
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_TLS_CONTEXT = ssl.create_default_context()


def capabilities(local_mode=True, version=None):
    if version is None:
        try:
            from .. import __version__ as version
        except ImportError:
            version = "0.0.0"
    max_bytes = MAX_UPLOAD if local_mode else VERCEL_MAX_UPLOAD
    return {
        "version": version,
        "mode": "local" if local_mode else "cloud",
        "max_upload_bytes": max_bytes,
        "max_upload_label": f"{max_bytes // (1024 ** 2)} MiB",
        "folder_scan": bool(local_mode),
        "yara_write": bool(local_mode),
    }


def parse_multipart_compare(content_type, raw):
    header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1")
    msg = BytesParser(policy=email_policy).parsebytes(header + raw)
    if not msg.is_multipart():
        raise ValueError("Expected multipart/form-data.")
    files = {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if name in ("file_a", "file_b"):
            filename = part.get_filename() or name
            payload = part.get_payload(decode=True)
            files[name] = (filename, payload if payload is not None else b"")
    if "file_a" not in files or "file_b" not in files:
        raise ValueError("Both file_a and file_b are required.")
    return files["file_a"], files["file_b"]


def safe_name(name):
    cleaned = "".join(c if c.isascii() and (c.isalnum() or c in "._-") else "_" for c in name)
    return cleaned[:120] or "extracted.bin"


def validate_content_length(length, max_bytes=MAX_UPLOAD):
    if not 0 <= length <= max_bytes:
        raise ValueError(f"Maximum request size is {max_bytes // (1024 ** 2)} MiB.")


def validate_extraction(source_size, offset, size):
    if offset < 0 or size < 0:
        raise ValueError("Invalid extraction range.")
    if offset > source_size or size > source_size - offset:
        raise ValueError("Invalid extraction range.")
    return offset + size


def allowed_scan_roots():
    configured = os.environ.get("FILEDNA_SCAN_ROOTS")
    values = configured.split(os.pathsep) if configured is not None else [str(Path.home())]
    roots = []
    for value in values:
        value = value.strip()
        if not value:
            continue
        path = Path(value).expanduser()
        if not path.is_absolute():
            raise ValueError("FILEDNA_SCAN_ROOTS entries must be absolute paths.")
        resolved = path.resolve()
        if not resolved.is_dir():
            raise ValueError(f"Configured scan root is not a directory: {resolved}")
        if resolved not in roots:
            roots.append(resolved)
    if not roots:
        raise ValueError("No folder scan roots are configured.")
    return roots


def resolve_scan_folder(folder):
    if not isinstance(folder, str) or not folder:
        raise ValueError("Choose a folder to scan.")
    resolved = Path(folder).expanduser().resolve()
    if not resolved.is_dir():
        raise ValueError(f"Not a directory: {resolved}")
    if not any(resolved.is_relative_to(root) for root in allowed_scan_roots()):
        raise ValueError("Folder is outside the configured scan roots.")
    return resolved


def _resolve_public_address(host, port):
    if "%" in host:
        raise ValueError("Scoped IP addresses are not allowed.")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii").rstrip(".")
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (UnicodeError, OSError) as exc:
            raise ValueError("The requested host could not be resolved.") from exc
        addresses = {record[4][0].split("%", 1)[0] for record in records}
    else:
        addresses = {str(literal)}

    parsed = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError("The requested host resolved to an invalid address.") from exc
        if not ip.is_global:
            raise ValueError("The requested host is not publicly reachable.")
        parsed.append(ip)
    if not parsed:
        raise ValueError("The requested host could not be resolved.")
    return sorted(parsed, key=lambda ip: (ip.version, int(ip)))[0].compressed


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout, context=_TLS_CONTEXT)
        self.address = address

    def connect(self):
        raw_socket = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except Exception:
            raw_socket.close()
            raise


def _read_bounded(response, max_bytes=MAX_UPLOAD):
    chunks = []
    total = 0
    while True:
        chunk = response.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Remote response exceeds {max_bytes // (1024 ** 2)} MiB.")
        chunks.append(chunk)


def fetch_https(url, timeout=20, max_bytes=MAX_UPLOAD):
    if not isinstance(url, str) or not url or len(url) > 8192 or any(ord(char) < 32 for char in url):
        raise ValueError("Invalid URL.")
    for redirect_count in range(MAX_REDIRECTS + 1):
        try:
            parts = urlsplit(url)
            port = parts.port or 443
        except ValueError as exc:
            raise ValueError("Invalid URL or port.") from exc
        if parts.scheme.lower() != "https" or not parts.hostname:
            raise ValueError("Use a public HTTPS URL.")
        if parts.username or parts.password:
            raise ValueError("Credentials in URLs are not allowed.")

        hostname = parts.hostname.rstrip(".")
        address = _resolve_public_address(hostname, port)
        is_ipv6 = ":" in hostname
        host_header = f"[{hostname}]" if is_ipv6 else hostname
        if port != 443:
            host_header += f":{port}"
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        connection = _PinnedHTTPSConnection(hostname, port, address, timeout)
        try:
            connection.putrequest("GET", path, skip_accept_encoding=True)
            connection.putheader("Host", host_header)
            connection.putheader("User-Agent", "FileDNA/1.0")
            connection.putheader("Connection", "close")
            connection.endheaders()
            response = connection.getresponse()

            if response.status in _REDIRECT_STATUSES:
                location = response.getheader("Location")
                if not location:
                    raise ValueError("Remote redirect did not include a destination.")
                if redirect_count == MAX_REDIRECTS:
                    raise ValueError("Too many redirects.")
                url = urljoin(url, location)
                continue
            if not 200 <= response.status < 300:
                raise ValueError(f"Remote server returned HTTP {response.status}.")
            body = _read_bounded(response, max_bytes=max_bytes)
            content_type = response.getheader("Content-Type", "application/octet-stream")
            content_type = content_type.split(";", 1)[0].strip()
            if not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+", content_type):
                content_type = "application/octet-stream"
            return body, content_type
        finally:
            connection.close()

    raise ValueError("Too many redirects.")
