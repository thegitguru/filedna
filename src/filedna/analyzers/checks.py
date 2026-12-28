import base64
import binascii
import hashlib
import math
import re
from collections import Counter
from pathlib import Path

# (magic bytes, offset, type name, usual extensions)
SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image", {".png"}),
    (b"\xff\xd8\xff", 0, "JPEG image", {".jpg", ".jpeg"}),
    (b"GIF87a", 0, "GIF image", {".gif"}),
    (b"GIF89a", 0, "GIF image", {".gif"}),
    (b"BM", 0, "BMP image", {".bmp", ".dib"}),
    (b"P6", 0, "PPM image", {".ppm", ".pnm"}),
    (b"P3", 0, "PPM image", {".ppm", ".pnm"}),
    (b"II*\x00", 0, "TIFF image", {".tif", ".tiff"}),
    (b"MM\x00*", 0, "TIFF image", {".tif", ".tiff"}),
    (b"%PDF-", 0, "PDF document", {".pdf"}),
    (b"PK\x03\x04", 0, "ZIP container", {
        ".zip", ".docx", ".xlsx", ".pptx", ".docm",
        ".xlsm", ".pptm", ".jar", ".apk", ".odt", ".epub",
    }),
    (b"Rar!\x1a\x07", 0, "RAR archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", {".7z"}),
    (b"\x1f\x8b\x08", 0, "GZIP archive", {".gz", ".tgz"}),
    (b"MZ", 0, "Windows executable (PE)", {".exe", ".dll", ".sys", ".scr"}),
    (b"\x7fELF", 0, "Linux executable (ELF)", {"", ".so", ".elf", ".o", ".bin"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "Legacy Office (OLE2)", {".doc", ".xls", ".ppt", ".msi", ".msg"}),
    (b"SQLite format 3\x00", 0, "SQLite database", {".db", ".sqlite", ".sqlite3"}),
    (b"ftyp", 4, "MP4/MOV/HEIC media", {".mp4", ".mov", ".m4a", ".heic"}),
    (b"ID3", 0, "MP3 audio", {".mp3"}),
    (b"RIFF", 0, "RIFF media (WAV/AVI/WebP)", {".wav", ".avi", ".webp"}),
    (b"\x1a\x45\xdf\xa3", 0, "WebM / Matroska media", {".webm", ".mkv", ".mka"}),
    (b"\xd4\xc3\xb2\xa1", 0, "PCAP capture", {".pcap"}),
    (b"\xa1\xb2\xc3\xd4", 0, "PCAP capture", {".pcap"}),
    (b"\x0a\x0d\x0d\x0a", 0, "PCAPNG capture", {".pcapng"}),
    (b"ElfFile\x00", 0, "Windows Event Log (EVTX)", {".evtx"}),
    (b"regf", 0, "Windows Registry Hive", {".dat", ".hiv"}),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", 0, "Windows Shortcut (LNK)", {".lnk"}),
    (b"\x00\x00\x01\x00", 0, "ICO icon", {".ico"}),
]

PATTERNS = {
    "urls": rb"https?://[^\s\"'<>\x00-\x1f\x7f-\xff]{4,200}",
    "emails": rb"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,4}\.[A-Za-z]{2,10}",
    "ipv4": rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])",
}

SUSPICIOUS = [
    b"powershell", b"cmd.exe", b"-EncodedCommand", b"FromBase64String", b"eval(",
    b"CreateRemoteThread", b"VirtualAllocEx", b"WriteProcessMemory",
    b"/bin/sh", b"Invoke-Expression", b"DownloadString",
]

EXECUTABLE_EXTS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".msi", ".com", ".pif", ".hta",
    ".sh", ".elf", ".cpl", ".jar",
}

DECOY_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".zip",
}


def make_finding(severity, title, reason):
    """Create a structured finding with severity ('low'|'medium'|'high'), title, and one-sentence reason."""
    return {"severity": severity, "title": title, "reason": reason}


def hashes(data, names=("md5", "sha1", "sha256")):
    hs = {n: hashlib.new(n) for n in names}
    for i in range(0, len(data), 1 << 20):
        block = data[i:i + (1 << 20)]
        for h in hs.values():
            h.update(block)
    return {n: h.hexdigest() for n, h in hs.items()}


def fuzzy_hash(data):
    """Compute a lightweight pure-Python rolling-window fuzzy signature (or TLSH if installed)."""
    try:
        import tlsh  # type: ignore
        if len(data) >= 50:
            return tlsh.hash(data)
    except ImportError:
        pass
    if not data:
        return "0" * 16
    # 16-bucket byte-histogram quantized signature
    buckets = [0] * 16
    for b in data[:131072]:
        buckets[b >> 4] += 1
    total = sum(buckets) or 1
    return "".join(f"{min(15, int(c * 16 / total)):x}" for c in buckets)


def fuzzy_similarity(sig_a, sig_b):
    """Return similarity percentage (0-100) between two fuzzy_hash signatures."""
    if not sig_a or not sig_b or len(sig_a) != len(sig_b):
        return 0.0
    matches = sum(1 for a, b in zip(sig_a, sig_b) if a == b)
    return round(matches * 100.0 / len(sig_a), 1)


def entropy(data):
    counts = Counter()
    for i in range(0, len(data), 1 << 20):
        counts.update(data[i:i + (1 << 20)])
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values()) if n else 0.0


def entropy_profile(data):
    """Return one rounded entropy measurement for each of evenly partitioned byte ranges."""
    buckets = 64
    length = len(data)
    base_size, remainder = divmod(length, buckets)
    profile = []
    for index in range(buckets):
        start = index * base_size + min(index, remainder)
        end = start + base_size + (1 if index < remainder else 0)
        profile.append(round(entropy(data[start:end]), 2))
    return profile


def identify(data):
    for magic, off, name, exts in SIGNATURES:
        if len(data) >= off + len(magic) and data[off:off + len(magic)] == magic:
            return name, exts
    sample = data[:4096]
    if sample and b"\x00" not in sample and sum(b >= 32 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95:
        return "Text", None
    return "Unknown binary", None


def extract_iocs(data, limit=25):
    found = {}
    for key, pattern in PATTERNS.items():
        values = []
        for m in re.finditer(pattern, data):
            v = m.group().decode("ascii", "replace")
            if v not in values:
                values.append(v)
            if len(values) >= limit:
                break
        if values:
            found[key] = values
    return found


def has_double_extension(filename):
    """Return True if filename has a decoy document/image extension followed by an executable extension."""
    parts = Path(filename).name.lower().split(".")
    if len(parts) < 3:
        return False
    last_ext = "." + parts[-1]
    prev_ext = "." + parts[-2]
    return last_ext in EXECUTABLE_EXTS and prev_ext in DECOY_EXTS


def scan_secrets(data):
    """Scan text/config data for common leaked secrets (AWS keys, GitHub tokens, JWTs, private keys)."""
    patterns = (
        ("AWS Access Key", rb"\bAKIA[0-9A-Z]{16}\b"),
        ("GitHub Token", rb"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
        ("Private Key", rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        ("JWT Token", rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    )
    hits = []
    sample = data[:524288]
    for label, rx in patterns:
        m = re.search(rx, sample)
        if m:
            val = m.group(0).decode("ascii", "replace")
            hits.append({"type": label, "offset": m.start(), "preview": val[:12] + "..."})
    return hits


def favicon_hash(data):
    """Compute Shodan-compatible MurmurHash3 (32-bit signed) of base64-encoded ICO data."""
    import base64
    b64 = base64.encodebytes(data)
    length = len(b64)
    h = 0
    c1, c2 = 0xCC9E2D51, 0x1B873593
    for i in range(0, length - (length % 4), 4):
        k = int.from_bytes(b64[i:i + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = length % 4
    if tail:
        k = int.from_bytes(b64[length - tail:], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h >= 0x80000000 else h
    last_ext = "." + parts[-1]
    prev_ext = "." + parts[-2]
    return last_ext in EXECUTABLE_EXTS and prev_ext in DECOY_EXTS


def check_filename(name, exts, findings):
    """Check filename for extension mismatch, bidi override, and double extensions."""
    suffix = Path(name).suffix.lower()
    if exts and suffix not in exts:
        findings.append(make_finding(
            "medium",
            "Extension mismatch",
            f"Filename extension '{suffix or '(none)'}' differs from the detected file signature.",
        ))
    if "\u202e" in name:
        findings.append(make_finding(
            "high",
            "Unicode direction override",
            "Filename contains a right-to-left override character (U+202E) often used to disguise extensions.",
        ))
    if has_double_extension(name):
        findings.append(make_finding(
            "high",
            "Double extension detected",
            f"Filename '{Path(name).name}' pairs a decoy document/image extension with an executable extension.",
        ))


def is_path_traversal(entry_name):
    """Check if an archive entry name attempts path traversal or uses an absolute path."""
    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return True
    parts = [p for p in normalized.split("/") if p]
    return ".." in parts


def detect_c2pa(data, ftype):
    """Detect C2PA markers and report readable metadata without claiming signature verification."""
    markers = []
    if b"c2pa" in data or b"jumb" in data or b"caBX" in data or b"urn:c2pa:" in data:
        for tag, label in (
            (b"c2pa.claim", "C2PA claim"),
            (b"c2pa.assertions", "C2PA assertions"),
            (b"c2pa.signature", "C2PA signature"),
            (b"jumb", "JUMBF box"),
            (b"caBX", "PNG caBX chunk"),
            (b"urn:c2pa:", "C2PA URN"),
        ):
            if tag in data:
                markers.append(label)
    if not markers:
        return None
    # Try to extract a readable claim_generator string if present
    gen_match = re.search(rb"claim_generator[\x00-\x20\"':]{1,8}([A-Za-z0-9_.\-/ ]{3,80})", data)
    generator = gen_match.group(1).decode("ascii", "replace").strip() if gen_match else None
    metadata_readable = False
    note = "C2PA markers were detected; cryptographic signature verification was not performed."
    manifest_details = {}
    warning = None
    try:
        import c2pa  # type: ignore
    except ImportError:
        warning = "C2PA markers were found, but c2pa-python is not installed."
    else:
        import io as _io
        import json as _json
        try:
            fmt = "image/jpeg" if "JPEG" in ftype else "image/png" if "PNG" in ftype else "application/octet-stream"
            reader = c2pa.Reader(fmt, _io.BytesIO(data))
            manifest_json = reader.json()
            if manifest_json:
                parsed = _json.loads(manifest_json) if isinstance(manifest_json, (str, bytes, bytearray)) else manifest_json
                if not isinstance(parsed, dict):
                    raise ValueError("C2PA manifest metadata was not a JSON object.")
                metadata_readable = True
                note = "C2PA manifest metadata was readable; cryptographic signature verification was not performed, so the credentials remain unverified."
                active_id = parsed.get("active_manifest")
                manifests = parsed.get("manifests", {})
                active = manifests.get(active_id, {}) if isinstance(manifests, dict) else {}
                if isinstance(active, dict):
                    generator = active.get("claim_generator") or generator
                    signature_info = active.get("signature_info", {})
                    assertions = active.get("assertions", [])
                    manifest_details = {
                        "claim_generator": active.get("claim_generator"),
                        "title": active.get("title"),
                        "format": active.get("format"),
                        "instance_id": active.get("instance_id"),
                        "assertions": [a.get("label") for a in assertions if isinstance(a, dict) and a.get("label")]
                        if isinstance(assertions, list) else [],
                        "signature_issuer": signature_info.get("issuer")
                        if isinstance(signature_info, dict) else None,
                    }
                    manifest_details = {k: v for k, v in manifest_details.items() if v}
            else:
                warning = "C2PA markers were found, but the optional parser returned no manifest metadata."
        except (c2pa.C2paError, ValueError, TypeError, OSError, RuntimeError) as exc:
            warning = f"C2PA metadata could not be parsed: {str(exc)[:200]}"
    out = {
        "present": True,
        "status": "unverified",
        "metadata_readable": metadata_readable,
        "verification_performed": False,
        "markers": markers,
        "claim_generator": generator,
        "note": note,
    }
    if warning:
        out["warning"] = warning
    out.update(manifest_details)
    return out


def _find_eof_offset(data, ftype):
    if ftype == "PNG image":
        i = data.find(b"IEND")
        return i + 8 if i >= 0 else -1
    if ftype == "JPEG image":
        i = data.rfind(b"\xff\xd9")
        return i + 2 if i >= 0 else -1
    if ftype == "GIF image":
        i = data.rfind(b";")
        return i + 1 if i >= 0 else -1
    return -1


def _zip_eocd_candidates(data):
    signature = b"PK\x05\x06"
    candidates = []
    cursor = len(data)
    while True:
        position = data.rfind(signature, 0, cursor)
        if position < 0:
            break
        if position + 22 <= len(data):
            comment_size = int.from_bytes(data[position + 20:position + 22], "little")
            comment_start = position + 22
            comment_end = comment_start + comment_size
            if comment_end > len(data):
                cursor = position
                continue
            disk = int.from_bytes(data[position + 4:position + 6], "little")
            central_disk = int.from_bytes(data[position + 6:position + 8], "little")
            disk_entries = int.from_bytes(data[position + 8:position + 10], "little")
            total_entries = int.from_bytes(data[position + 10:position + 12], "little")
            central_size = int.from_bytes(data[position + 12:position + 16], "little")
            central_offset = int.from_bytes(data[position + 16:position + 20], "little")
            plausible = (
                comment_end <= len(data)
                and disk == 0
                and central_disk == 0
                and disk_entries == total_entries
                and 0 < total_entries < 0xFFFF
                and total_entries <= 2000
                and central_size != 0xFFFFFFFF
                and central_offset != 0xFFFFFFFF
            )
            if not plausible:
                cursor = position
                continue
        candidates.append(position)
        cursor = position

    filtered = []
    comment_end = -1
    for position in sorted(candidates):
        if position < comment_end:
            continue
        filtered.append(position)
        if position + 22 <= len(data):
            size = int.from_bytes(data[position + 20:position + 22], "little")
            comment_end = max(comment_end, position + 22 + size)
    return sorted(filtered, reverse=True)


def _validated_zip_end(data, start, end_candidates):
    """Return the end of a structurally valid non-ZIP64 archive starting at start."""
    local_signature = b"PK\x03\x04"
    central_signature = b"PK\x01\x02"
    if start < 0 or data[start:start + 4] != local_signature:
        return None

    for end in end_candidates:
        if end < start + 30 or end + 22 > len(data):
            continue

        disk = int.from_bytes(data[end + 4:end + 6], "little")
        central_disk = int.from_bytes(data[end + 6:end + 8], "little")
        disk_entries = int.from_bytes(data[end + 8:end + 10], "little")
        total_entries = int.from_bytes(data[end + 10:end + 12], "little")
        central_size = int.from_bytes(data[end + 12:end + 16], "little")
        central_offset = int.from_bytes(data[end + 16:end + 20], "little")
        comment_size = int.from_bytes(data[end + 20:end + 22], "little")
        archive_end = end + 22 + comment_size
        if (
            archive_end > len(data)
            or disk != 0
            or central_disk != 0
            or disk_entries != total_entries
            or total_entries == 0
            or total_entries in (0xFFFF,)
            or central_size == 0xFFFFFFFF
            or central_offset == 0xFFFFFFFF
            or total_entries > 2000
            or central_size > 8 * 1024 * 1024
            or start + central_offset + central_size != end
        ):
            continue

        central_pos = start + central_offset
        central_end = central_pos + central_size
        valid = True
        for _entry in range(total_entries):
            if central_pos + 46 > central_end or data[central_pos:central_pos + 4] != central_signature:
                valid = False
                break
            flags = int.from_bytes(data[central_pos + 8:central_pos + 10], "little")
            method = int.from_bytes(data[central_pos + 10:central_pos + 12], "little")
            crc = int.from_bytes(data[central_pos + 16:central_pos + 20], "little")
            compressed = int.from_bytes(data[central_pos + 20:central_pos + 24], "little")
            uncompressed = int.from_bytes(data[central_pos + 24:central_pos + 28], "little")
            name_size = int.from_bytes(data[central_pos + 28:central_pos + 30], "little")
            extra_size = int.from_bytes(data[central_pos + 30:central_pos + 32], "little")
            entry_comment_size = int.from_bytes(data[central_pos + 32:central_pos + 34], "little")
            entry_disk = int.from_bytes(data[central_pos + 34:central_pos + 36], "little")
            local_offset = int.from_bytes(data[central_pos + 42:central_pos + 46], "little")
            record_size = 46 + name_size + extra_size + entry_comment_size
            record_end = central_pos + record_size
            if (
                record_end > central_end
                or entry_disk != 0
                or compressed == 0xFFFFFFFF
                or uncompressed == 0xFFFFFFFF
                or local_offset == 0xFFFFFFFF
            ):
                valid = False
                break

            local_pos = start + local_offset
            if local_pos + 30 > central_pos or data[local_pos:local_pos + 4] != local_signature:
                valid = False
                break
            local_flags = int.from_bytes(data[local_pos + 6:local_pos + 8], "little")
            local_method = int.from_bytes(data[local_pos + 8:local_pos + 10], "little")
            local_crc = int.from_bytes(data[local_pos + 14:local_pos + 18], "little")
            local_compressed = int.from_bytes(data[local_pos + 18:local_pos + 22], "little")
            local_uncompressed = int.from_bytes(data[local_pos + 22:local_pos + 26], "little")
            local_name_size = int.from_bytes(data[local_pos + 26:local_pos + 28], "little")
            local_extra_size = int.from_bytes(data[local_pos + 28:local_pos + 30], "little")
            data_pos = local_pos + 30 + local_name_size + local_extra_size
            local_end = data_pos + compressed
            if (
                local_end > central_pos
                or local_flags != flags
                or local_method != method
                or data[local_pos + 30:local_pos + 30 + local_name_size]
                != data[central_pos + 46:central_pos + 46 + name_size]
            ):
                valid = False
                break
            if not (flags & 0x0008) and (local_crc != crc or local_compressed != compressed or local_uncompressed != uncompressed):
                valid = False
                break
            if flags & 0x0008 and (
                local_crc not in (0, crc)
                or local_compressed not in (0, compressed)
                or local_uncompressed not in (0, uncompressed)
            ):
                valid = False
                break
            central_pos = record_end

        if valid and central_pos == central_end:
            return archive_end
    return None


def find_carvable_segments(data, ftype):
    """Identify appended or embedded file segments for safe download-only extraction."""
    segments = []
    covered_ranges = []
    zip_eocd_candidates = _zip_eocd_candidates(data)

    end = _find_eof_offset(data, ftype)
    if 0 <= end < len(data):
        tail = data[end:]
        if len(tail) > 0:
            kind, _ = identify(tail)
            confidence = "EOF marker"
            if kind == "ZIP container":
                if _validated_zip_end(data, end, zip_eocd_candidates) is None:
                    kind = "Unknown binary"
                    confidence = "EOF marker; ZIP structure not validated"
                else:
                    confidence = "structurally validated"
            segments.append({
                "id": f"appended_{end}",
                "offset": end,
                "size": len(tail),
                "type": kind,
                "sha256": hashlib.sha256(tail).hexdigest(),
                "filename": f"extracted_appended_{end}.bin",
                "reason": "Appended data after end-of-file marker",
                "confidence": confidence,
            })
            covered_ranges.append((end, len(data)))

    if ftype != "ZIP container":
        embedded_sigs = (
            (b"PK\x03\x04", "ZIP", ".zip", 1),
            (b"Rar!\x1a\x07", "RAR", ".rar", 1),
            (b"7z\xbc\xaf\x27\x1c", "7-Zip", ".7z", 1),
            (b"%PDF-1.", "PDF", ".pdf", 1),
            (b"MZ", "Windows PE", ".exe.bin", 200),
        )
        for magic, label, ext, min_off in embedded_sigs:
            if label == "ZIP":
                pos = data.find(magic, min_off)
                attempts = 0
                while pos >= min_off and attempts < 64:
                    attempts += 1
                    if any(start <= pos < finish for start, finish in covered_ranges):
                        pos = data.find(magic, pos + 1)
                        continue
                    zip_end = _validated_zip_end(data, pos, zip_eocd_candidates)
                    if zip_end is not None:
                        chunk = data[pos:zip_end]
                        segments.append({
                            "id": f"embedded_{pos}",
                            "offset": pos,
                            "size": len(chunk),
                            "type": label,
                            "sha256": hashlib.sha256(chunk).hexdigest(),
                            "filename": f"extracted_{label.lower()}_{pos}{ext}",
                            "reason": f"Embedded structurally valid {label} archive at offset {pos}",
                            "confidence": "structurally validated",
                        })
                        covered_ranges.append((pos, zip_end))
                    pos = data.find(magic, pos + 1)
                continue

            pos = data.find(magic, min_off)
            if pos >= min_off and not any(start <= pos < finish for start, finish in covered_ranges):
                if label == "Windows PE" and b"This program cannot be run in DOS mode" not in data[pos:pos + 256]:
                    continue
                chunk = data[pos:]
                segments.append({
                    "id": f"embedded_{pos}",
                    "offset": pos,
                    "size": len(chunk),
                    "type": label,
                    "sha256": hashlib.sha256(chunk).hexdigest(),
                    "filename": f"extracted_{label.lower().replace(' ', '_')}_{pos}{ext}",
                    "reason": f"Embedded {label} signature at offset {pos}",
                    "confidence": "signature only",
                })
                covered_ranges.append((pos, len(data)))

    return segments


def structure_checks(data, ftype, findings):
    end = _find_eof_offset(data, ftype)
    if ftype == "JPEG image" and data.find(b"Exif\0\0", 0, 65536) >= 0:
        findings.append(make_finding(
            "low",
            "EXIF metadata present",
            "JPEG contains EXIF metadata which may include camera model, timestamps, or GPS coordinates.",
        ))
    elif ftype == "PDF document":
        for key, sev in (
            (b"/JavaScript", "high"),
            (b"/OpenAction", "high"),
            (b"/Launch", "high"),
            (b"/EmbeddedFile", "medium"),
            (b"/Encrypt", "medium"),
        ):
            if data.find(key) >= 0:
                findings.append(make_finding(
                    sev,
                    f"PDF contains {key.decode()}",
                    f"The PDF declares {key.decode()}, which can trigger automatic actions or embed active content.",
                ))
        updates = len(re.findall(rb"%%EOF", data))
        if updates > 1:
            findings.append(make_finding(
                "low",
                f"PDF has {updates} EOF markers",
                "Multiple %%EOF markers indicate incremental saves or linearized structure.",
            ))

    if 0 <= end < len(data):
        findings.append(make_finding(
            "medium",
            f"Appended data after {ftype}",
            f"{len(data) - end} bytes are appended after the expected end-of-file marker at offset {end}.",
        ))

    if ftype != "ZIP container":
        for magic, label in (
            (b"PK\x03\x04", "ZIP"),
            (b"Rar!\x1a\x07", "RAR"),
            (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
            (b"%PDF-1.", "PDF"),
            (b"This program cannot be run in DOS mode", "Windows program"),
        ):
            pos = data.find(magic, 1)
            if pos > (200 if label == "Windows program" else 0):
                findings.append(make_finding(
                    "high",
                    f"Embedded {label} signature",
                    f"An embedded {label} signature was found at byte offset {pos}.",
                ))


# --- Pure-Python YARA-subset fallback + optional yara-python support ---

def _parse_yara_rules_text(text):
    """Parse the deliberately limited pure-Python YARA fallback subset."""
    rules = []
    rule_re = re.compile(
        r"(?ms)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+([A-Za-z_]\w*)"
        r"(?:[ \t]*:[ \t]*[A-Za-z_]\w*(?:[ \t]+[A-Za-z_]\w*)*)?\s*\{(.*?)^[ \t]*\}"
    )
    for m in rule_re.finditer(text):
        name = m.group(1)
        body = m.group(2)
        strings = {}
        unsupported = []
        sec_str = re.search(
            r"(?ms)^[ \t]*strings[ \t]*:[ \t]*(.*?)(?=^[ \t]*(?:condition|meta)[ \t]*:|\Z)",
            body,
        )
        sec_cond = re.search(r"(?ms)^[ \t]*condition[ \t]*:[ \t]*(.*)\Z", body)
        if sec_str:
            for line in sec_str.group(1).splitlines():
                line = line.strip()
                if not line or line.startswith(("//", "/*", "*", "*/")):
                    continue
                sm = re.match(r"(\$\w+)\s*=\s*(.+)", line)
                if not sm:
                    unsupported.append("Unsupported string declaration.")
                    continue
                var, val = sm.group(1), sm.group(2).strip()
                try:
                    if var in strings:
                        raise ValueError("Duplicate string identifier.")
                    literal = re.fullmatch(r'"((?:\\.|[^"\\])*)"\s*(.*)', val, re.S)
                    regex = re.fullmatch(r"/((?:\\.|[^/\\])*)/([A-Za-z ]*)", val, re.S)
                    hex_string = re.fullmatch(r"\{(.*?)\}\s*([A-Za-z ]*)", val, re.S)
                    if literal:
                        raw = _decode_yara_literal(literal.group(1))
                        modifiers = set(literal.group(2).lower().split())
                        if modifiers - {"ascii", "wide", "nocase"}:
                            raise ValueError("Literal string modifier is unsupported.")
                        variants = []
                        if not modifiers or "ascii" in modifiers:
                            variants.append(re.escape(raw))
                        if "wide" in modifiers:
                            variants.append(re.escape(b"".join(bytes((byte, 0)) for byte in raw)))
                        if not variants:
                            raise ValueError("Literal string has no supported encoding.")
                        pattern = variants[0] if len(variants) == 1 else b"(?:" + b"|".join(variants) + b")"
                        strings[var] = re.compile(pattern, re.I if "nocase" in modifiers else 0)
                    elif regex:
                        raise ValueError("Regular-expression strings are unsupported in the Python fallback.")
                    elif hex_string:
                        if hex_string.group(2).strip():
                            raise ValueError("Hex string modifiers are unsupported.")
                        tokens = hex_string.group(1).split()
                        if not tokens:
                            raise ValueError("Hex string is empty.")
                        pattern = bytearray()
                        for token in tokens:
                            if token == "??":
                                pattern.extend(b".")
                            elif re.fullmatch(r"[0-9a-fA-F]{2}", token):
                                pattern.extend(re.escape(bytes((int(token, 16),))))
                            else:
                                raise ValueError("Only complete bytes and ?? wildcards are supported in hex strings.")
                        strings[var] = re.compile(bytes(pattern), re.S)
                    else:
                        raise ValueError("String type is unsupported.")
                except (ValueError, UnicodeEncodeError, re.error) as exc:
                    unsupported.append(str(exc))

        if not sec_cond or not sec_cond.group(1).strip():
            unsupported.append("Rule has no supported condition section.")
            condition = None
        else:
            try:
                cond_clean = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", sec_cond.group(1), flags=re.S))
                condition = _parse_yara_condition(cond_clean, strings)
            except ValueError as exc:
                unsupported.append(str(exc))
                condition = None
        rules.append({
            "name": name,
            "strings": strings,
            "condition": condition,
            "unsupported": "; ".join(dict.fromkeys(unsupported)) or None,
        })
    return rules


def _decode_yara_literal(value):
    output = bytearray()
    index = 0
    escapes = {"n": b"\n", "r": b"\r", "t": b"\t", "0": b"\x00", "\\": b"\\", '"': b'"'}
    while index < len(value):
        if value[index] != "\\":
            output.extend(value[index].encode("utf-8"))
            index += 1
            continue
        index += 1
        if index >= len(value):
            raise ValueError("Literal string ends with an incomplete escape.")
        char = value[index]
        if char == "x" and index + 2 < len(value) and re.fullmatch(r"[0-9a-fA-F]{2}", value[index + 1:index + 3]):
            output.append(int(value[index + 1:index + 3], 16))
            index += 3
        elif char in escapes:
            output.extend(escapes[char])
            index += 1
        else:
            raise ValueError("Literal string escape is unsupported.")
    return bytes(output)


def _parse_yara_condition(expression, strings):
    tokens = []
    position = 0
    while position < len(expression):
        if expression[position].isspace():
            position += 1
            continue
        remaining = expression[position:]
        group = re.match(r"(?i)(any|all)\s+of\s+(them|\(\s*\$[\w*]+(?:\s*,\s*\$[\w*]+)*\s*\))", remaining)
        if group:
            mode = group.group(1).lower()
            if group.group(2).lower() == "them":
                selected = list(strings)
            else:
                selectors = re.findall(r"\$([\w*]+)", group.group(2))
                selected = []
                for selector in selectors:
                    matches = [key for key in strings if key[1:].startswith(selector[:-1])] if selector.endswith("*") else ["$" + selector]
                    selected.extend(key for key in matches if key in strings and key not in selected)
            if not selected:
                raise ValueError("String group selects no declared strings.")
            tokens.append(("atom", ("group", mode, selected)))
            position += group.end()
            continue

        size = re.match(r"(?i)filesize\s*(==|!=|<=|>=|<|>)\s*(\d+)\s*(B|KB|MB|GB)?(?![\w])", remaining)
        if size:
            units = {"b": 1, "kb": 1024, "mb": 1024 ** 2, "gb": 1024 ** 3}
            multiplier = units.get((size.group(3) or "b").lower(), 1)
            tokens.append(("atom", ("size", size.group(1), int(size.group(2)) * multiplier)))
            position += size.end()
            continue

        operator = re.match(r"(?i)(and|or|not)\b", remaining)
        if operator:
            tokens.append((operator.group(1).lower(), None))
            position += operator.end()
            continue
        if remaining[0] in "()":
            tokens.append((remaining[0], None))
            position += 1
            continue
        boolean = re.match(r"(?i)(true|false)\b", remaining)
        if boolean:
            tokens.append(("atom", ("boolean", boolean.group(1).lower() == "true")))
            position += boolean.end()
            continue
        string_ref = re.match(r"(\$[A-Za-z_]\w*)\b", remaining)
        if string_ref:
            ref = string_ref.group(1)
            if ref not in strings:
                raise ValueError(f"Condition references undeclared string {ref}.")
            tokens.append(("atom", ("string", ref)))
            position += string_ref.end()
            continue
        raise ValueError(f"Unsupported YARA condition near: {remaining[:40].strip()!r}.")

    index = 0

    def primary():
        nonlocal index
        if index >= len(tokens):
            raise ValueError("YARA condition ended unexpectedly.")
        kind, value = tokens[index]
        if kind == "(":
            index += 1
            node = disjunction()
            if index >= len(tokens) or tokens[index][0] != ")":
                raise ValueError("YARA condition has unmatched parentheses.")
            index += 1
            return node
        if kind == "atom":
            index += 1
            return value
        raise ValueError("Expected a YARA condition term.")

    def negation():
        nonlocal index
        if index < len(tokens) and tokens[index][0] == "not":
            index += 1
            return ("not", negation())
        return primary()

    def conjunction():
        nonlocal index
        node = negation()
        while index < len(tokens) and tokens[index][0] == "and":
            index += 1
            node = ("and", node, negation())
        return node

    def disjunction():
        nonlocal index
        node = conjunction()
        while index < len(tokens) and tokens[index][0] == "or":
            index += 1
            node = ("or", node, conjunction())
        return node

    if not tokens:
        raise ValueError("YARA condition is empty.")
    condition = disjunction()
    if index != len(tokens):
        raise ValueError("YARA condition contains unsupported or misplaced operators.")
    return condition


def _evaluate_yara_condition(condition, hits, filesize):
    kind = condition[0]
    if kind == "boolean":
        return condition[1]
    if kind == "string":
        return hits[condition[1]]
    if kind == "group":
        values = [hits[key] for key in condition[2]]
        return all(values) if condition[1] == "all" else any(values)
    if kind == "size":
        operators = {
            "==": lambda a, b: a == b,
            "!=": lambda a, b: a != b,
            "<": lambda a, b: a < b,
            "<=": lambda a, b: a <= b,
            ">": lambda a, b: a > b,
            ">=": lambda a, b: a >= b,
        }
        return operators[condition[1]](filesize, condition[2])
    if kind == "not":
        return not _evaluate_yara_condition(condition[1], hits, filesize)
    if kind == "and":
        return _evaluate_yara_condition(condition[1], hits, filesize) and _evaluate_yara_condition(condition[2], hits, filesize)
    if kind == "or":
        return _evaluate_yara_condition(condition[1], hits, filesize) or _evaluate_yara_condition(condition[2], hits, filesize)
    raise ValueError("Unknown parsed YARA condition node.")


def run_yara(data, rules_dir=None, rules_text=None):
    """Run YARA rules from rules_dir or rules_text against data. Uses yara-python if available."""
    sources = []
    if rules_text:
        sources.append(("inline", rules_text))
    if rules_dir is None:
        default_dir = Path(__file__).with_name("rules")
        if default_dir.is_dir():
            rules_dir = default_dir
    if rules_dir:
        rpath = Path(rules_dir)
        if rpath.is_file():
            sources.append((rpath.name, rpath.read_text(encoding="utf-8", errors="replace")))
        elif rpath.is_dir():
            for p in sorted(rpath.glob("*.yar*")):
                sources.append((p.name, p.read_text(encoding="utf-8", errors="replace")))

    if not sources:
        return []
    try:
        import yara  # type: ignore
    except ImportError:
        return _run_yara_fallback(data, sources)

    results = []
    for source_name, source_text in sources:
        try:
            compiled = yara.compile(source=source_text, includes=False)
            for match in compiled.match(data=data):
                results.append({"rule": match.rule, "source": source_name, "tags": list(match.tags)})
        except yara.Error as exc:
            results.append({
                "source": source_name,
                "error": f"YARA engine could not evaluate this source: {str(exc)[:200]}",
            })
    return results


def _run_yara_fallback(data, sources):
    results = []
    for source_name, source_text in sources:
        try:
            rules = _parse_yara_rules_text(source_text)
        except (ValueError, UnicodeEncodeError, re.error) as exc:
            results.append({"source": source_name, "error": f"Fallback parser failed: {str(exc)[:200]}"})
            continue
        if not rules:
            results.append({"source": source_name, "error": "No supported YARA rule definitions were found."})
            continue
        for rule in rules:
            if rule["unsupported"]:
                results.append({
                    "rule": rule["name"],
                    "source": source_name,
                    "error": f"Fallback does not support this rule: {rule['unsupported'][:200]}",
                })
                continue
            hits = {key: bool(pattern.search(data)) for key, pattern in rule["strings"].items()}
            if _evaluate_yara_condition(rule["condition"], hits, len(data)):
                results.append({
                    "rule": rule["name"],
                    "source": source_name,
                    "matched_strings": [key for key, matched in hits.items() if matched],
                })
    return results


def build_summary(findings):
    """Build a short top-level summary with severity counts and overall risk."""
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "low")
        if sev in counts:
            counts[sev] += 1
    if counts["high"] > 0:
        overall = "high"
    elif counts["medium"] > 0:
        overall = "medium"
    elif counts["low"] > 0:
        overall = "low"
    else:
        overall = "none"
    return {
        "overall_risk": overall,
        "counts": counts,
        "total": len(findings),
        "items": findings,
    }


def deobfuscate_payloads(data, limit=10):
    """Decode bounded textual Base64, PowerShell EncodedCommand, and hex-escaped payloads."""
    if not isinstance(limit, int):
        raise TypeError("limit must be an integer.")
    limit = min(max(limit, 0), 32)
    if not limit:
        return []

    max_matches_per_kind = 256
    max_encoded_chars = 8192
    sample = data
    decoded = []
    seen_payloads = set()

    def add_text(kind, offset, raw, encoding):
        if raw in seen_payloads:
            return
        try:
            text = raw.decode(encoding, "strict")
        except UnicodeDecodeError:
            return
        printable = sum(char.isprintable() or char in "\r\n\t" for char in text)
        if not text or printable / len(text) < 0.8:
            return
        seen_payloads.add(raw)
        decoded.append({"kind": kind, "offset": offset, "preview": text[:512]})

    ps_pattern = rb"(?i)(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/]{12,2048}={0,2})"
    for index, match in enumerate(re.finditer(ps_pattern, sample)):
        if index >= max_matches_per_kind or len(decoded) >= limit:
            break
        try:
            raw = base64.b64decode(match.group(1), validate=True)
            if len(raw) <= max_encoded_chars and len(raw) % 2 == 0:
                add_text("PowerShell EncodedCommand", match.start(1), raw, "utf-16-le")
        except (binascii.Error, ValueError):
            continue

    base64_pattern = rb"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,8192}={0,2}(?![A-Za-z0-9+/=])"
    for index, match in enumerate(re.finditer(base64_pattern, sample)):
        if index >= max_matches_per_kind or len(decoded) >= limit:
            break
        try:
            raw = base64.b64decode(match.group(0), validate=True)
            if len(raw) >= 12:
                add_text("Base64", match.start(), raw, "ascii")
        except (binascii.Error, ValueError):
            continue

    hex_pattern = rb"(?:\\x[0-9a-fA-F]{2}){8,512}"
    for index, match in enumerate(re.finditer(hex_pattern, sample)):
        if index >= max_matches_per_kind or len(decoded) >= limit:
            break
        try:
            raw = bytes.fromhex(match.group(0).replace(b"\\x", b"").decode("ascii"))
            add_text("Hex-escaped", match.start(), raw, "utf-8")
        except (UnicodeDecodeError, ValueError):
            continue
    return decoded


def detect_xor_pe(data):
    """Detect single-byte XOR-encoded Windows PE DOS stub."""
    target = b"This program cannot be run in DOS mode"
    sample = data[:65536]
    for key in range(1, 256):
        xored = bytes(b ^ key for b in target)
        pos = sample.find(xored)
        if pos >= 0:
            return {"key": hex(key), "offset": pos}
    return None


def map_mitre_attack(findings, data):
    """Map observed indicators and findings to MITRE ATT&CK technique IDs."""
    techniques = []
    titles = " ".join(f.get("title", "") for f in findings).lower()
    if any(k in data for k in (b"CreateRemoteThread", b"VirtualAllocEx", b"WriteProcessMemory")):
        techniques.append({"id": "T1055", "name": "Process Injection"})
    if b"powershell" in data.lower() or b"-encodedcommand" in data.lower():
        techniques.append({"id": "T1059.001", "name": "PowerShell"})
    if "vba macro" in titles:
        techniques.append({"id": "T1059.005", "name": "Visual Basic"})
    if "remote template" in titles or "external links" in titles:
        techniques.append({"id": "T1221", "name": "Template Injection"})
    if "double extension" in titles or "direction override" in titles:
        techniques.append({"id": "T1036.007", "name": "Masquerading: Double File Extension"})
    if "path traversal" in titles:
        techniques.append({"id": "T1083", "name": "File and Directory Discovery / Traversal"})
    return techniques


def detect_parasitic_attachments(data, ftype, carvable=None):
    """Detect parasitic/polyglot payloads appended after EOF or embedded inside host files."""
    if carvable is None:
        carvable = find_carvable_segments(data, ftype)
    attachments = []
    for seg in carvable:
        attachments.append({
            "kind": "appended" if seg["id"].startswith("appended_") else "embedded",
            "offset": seg["offset"],
            "size": seg["size"],
            "payload_type": seg["type"],
            "sha256": seg["sha256"],
            "filename": seg["filename"],
            "reason": seg["reason"],
            "confidence": seg.get("confidence", "signature only"),
        })
    return attachments


def check_hash_blocklist(sha256, blocklist_path=None):
    """Check a SHA-256 hash against an optional local blocklist_sha256.txt file."""
    path = Path(blocklist_path) if blocklist_path else Path(__file__).resolve().parent.parent.parent / "rules" / "blocklist_sha256.txt"
    if not path.is_file() or not sha256:
        return False

    target = str(sha256).lower()
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False

    for line in lines:
        value = line.strip().split()[0].lower() if line.strip() else ""
        if value and value == target:
            return True
    return False
