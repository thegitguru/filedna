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
        m = rx.search(sample)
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
    """Detect Content Credentials (C2PA / JUMBF) markers and always label them as unverified."""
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
    status = "unverified"
    note = "Content Credentials (C2PA) metadata was found, but cryptographic signature verification is not performed (unverified)."
    manifest_details = {}
    try:
        import c2pa  # type: ignore
        import io as _io
        import json as _json
        fmt = "image/jpeg" if "JPEG" in ftype else "image/png" if "PNG" in ftype else "application/octet-stream"
        reader = c2pa.Reader(fmt, _io.BytesIO(data))
        manifest_json = reader.json()
        if manifest_json:
            status = "verified"
            note = "Content Credentials (C2PA) manifest verified via c2pa-python."
            parsed = _json.loads(manifest_json)
            active_id = parsed.get("active_manifest")
            active = parsed.get("manifests", {}).get(active_id, {})
            if active:
                generator = active.get("claim_generator") or generator
                manifest_details = {
                    "claim_generator": active.get("claim_generator"),
                    "title": active.get("title"),
                    "format": active.get("format"),
                    "instance_id": active.get("instance_id"),
                    "assertions": [a.get("label") for a in active.get("assertions", []) if a.get("label")],
                    "signature_issuer": active.get("signature_info", {}).get("issuer"),
                }
                manifest_details = {k: v for k, v in manifest_details.items() if v}
    except ImportError:
        pass
    except Exception:
        status = "unverified"
    out = {
        "present": True,
        "status": status,
        "markers": markers,
        "claim_generator": generator,
        "note": note,
    }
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


def find_carvable_segments(data, ftype):
    """Identify appended or embedded file segments for safe download-only extraction."""
    segments = []
    seen_offsets = set()

    end = _find_eof_offset(data, ftype)
    if 0 <= end < len(data):
        tail = data[end:]
        if len(tail) > 0:
            kind, _ = identify(tail)
            segments.append({
                "id": f"appended_{end}",
                "offset": end,
                "size": len(tail),
                "type": kind,
                "sha256": hashlib.sha256(tail).hexdigest(),
                "filename": f"extracted_appended_{end}.bin",
                "reason": "Appended data after end-of-file marker",
            })
            seen_offsets.add(end)

    if ftype != "ZIP container":
        embedded_sigs = (
            (b"PK\x03\x04", "ZIP", ".zip", 1),
            (b"Rar!\x1a\x07", "RAR", ".rar", 1),
            (b"7z\xbc\xaf\x27\x1c", "7-Zip", ".7z", 1),
            (b"%PDF-1.", "PDF", ".pdf", 1),
            (b"MZ", "Windows PE", ".exe.bin", 200),
        )
        for magic, label, ext, min_off in embedded_sigs:
            pos = data.find(magic, min_off)
            if pos >= min_off and pos not in seen_offsets:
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
                })
                seen_offsets.add(pos)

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
    """Parse a lightweight subset of YARA rules (meta, strings, condition: any/all of them)."""
    rules = []
    rule_re = re.compile(r"rule\s+([A-Za-z_]\w*)\s*\{(.*?)\}", re.S)
    for m in rule_re.finditer(text):
        name = m.group(1)
        body = m.group(2)
        strings = {}
        cond = "any of them"
        sec_str = re.search(r"strings\s*:(.*?)(?:condition\s*:|\Z)", body, re.S)
        sec_cond = re.search(r"condition\s*:(.*)", body, re.S)
        if sec_cond:
            cond = sec_cond.group(1).strip()
        if sec_str:
            for line in sec_str.group(1).splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                sm = re.match(r"(\$\w+)\s*=\s*(.+)", line)
                if not sm:
                    continue
                var, val = sm.group(1), sm.group(2).strip()
                if val.startswith('"') and '"' in val[1:]:
                    end_q = val.rfind('"')
                    lit = val[1:end_q].encode("utf-8", "replace")
                    nocase = "nocase" in val[end_q + 1:]
                    flags = re.I if nocase else 0
                    strings[var] = re.compile(re.escape(lit), flags)
                elif val.startswith("/") and "/" in val[1:]:
                    end_r = val.rfind("/")
                    pat = val[1:end_r].encode("utf-8", "replace")
                    nocase = "i" in val[end_r + 1:]
                    strings[var] = re.compile(pat, re.I if nocase else 0)
                elif val.startswith("{") and val.endswith("}"):
                    hex_tokens = val[1:-1].split()
                    pat_bytes = b"".join(b"." if t == "??" else bytes.fromhex(t) for t in hex_tokens)
                    strings[var] = re.compile(pat_bytes, re.S)
        rules.append({"name": name, "strings": strings, "condition": cond})
    return rules


def run_yara(data, rules_dir=None, rules_text=None):
    """Run YARA rules from rules_dir or rules_text against data. Uses yara-python if available."""
    matches = []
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
        return matches

    try:
        import yara  # type: ignore
        for src_name, src_text in sources:
            compiled = yara.compile(source=src_text)
            for ym in compiled.match(data=data):
                matches.append({"rule": ym.rule, "source": src_name, "tags": list(ym.tags)})
        return matches
    except ImportError:
        pass
    except Exception:
        pass

    for src_name, src_text in sources:
        for rule in _parse_yara_rules_text(src_text):
            if not rule["strings"]:
                continue
            hits = {k: bool(rx.search(data)) for k, rx in rule["strings"].items()}
            cond = rule["condition"].lower()
            matched = all(hits.values()) if "all of them" in cond else any(hits.values())
            if matched:
                matches.append({
                    "rule": rule["name"],
                    "source": src_name,
                    "matched_strings": [k for k, v in hits.items() if v],
                })
    return matches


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
    """Safely decode Base64, PowerShell -EncodedCommand (UTF-16LE), and hex-escaped strings."""
    import base64
    decoded = []
    # PowerShell -EncodedCommand <b64>
    for m in re.finditer(rb"(?i)(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,2048})", data):
        try:
            raw = base64.b64decode(m.group(1), validate=True)
            txt = raw.decode("utf-16-le", "replace")
            if sum(c.isprintable() or c in "\r\n\t" for c in txt) / max(len(txt), 1) > 0.8:
                decoded.append({"kind": "PowerShell EncodedCommand", "offset": m.start(), "preview": txt[:512]})
        except Exception:
            pass
        if len(decoded) >= limit:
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
        })
    return attachments


def check_hash_blocklist(sha256, blocklist_path=None):
    """Check a SHA-256 hash against an optional local blocklist_sha256.txt file."""
    path = Path(blocklist_path) if blocklist_path else Path(__file__).resolve().parent.parent.parent / "rules" / "blocklist_sha256.txt"
    if not path.is_file() or not sha256:
        return False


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
        m = rx.search(sample)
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
    target = sha256.lower()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        h = line.strip().split()[0].lower() if line.strip() else ""
        if h == target:
            return True
    return False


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
        m = rx.search(sample)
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

    # Standalone long Base64 strings
    for m in re.finditer(rb"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])", data):
        if len(decoded) >= limit:
            break
        try:
            raw = base64.b64decode(m.group(0), validate=True)
            if len(raw) >= 12 and sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) / len(raw) > 0.95:
                txt = raw.decode("ascii", "replace")
                decoded.append({"kind": "Base64", "offset": m.start(), "preview": txt[:512]})
        except Exception:
            pass

    # \xNN hex-escaped sequences
    for m in re.finditer(rb"(?:\\x[0-9a-fA-F]{2}){8,}", data):
        if len(decoded) >= limit:
            break
        try:
            raw = bytes.fromhex(m.group(0).replace(b"\\x", b"").decode("ascii"))
            txt = raw.decode("utf-8", "replace")
            decoded.append({"kind": "Hex-escaped", "offset": m.start(), "preview": txt[:512]})
        except Exception:
            pass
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
        })
    return attachments


def check_hash_blocklist(sha256, blocklist_path=None):
    """Check a SHA-256 hash against an optional local blocklist_sha256.txt file."""
    path = Path(blocklist_path) if blocklist_path else Path(__file__).resolve().parent.parent.parent / "rules" / "blocklist_sha256.txt"
    if not path.is_file() or not sha256:
        return False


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
        m = rx.search(sample)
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
    target = sha256.lower()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        h = line.strip().split()[0].lower() if line.strip() else ""
        if h == target:
            return True
    return False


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
        m = rx.search(sample)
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
