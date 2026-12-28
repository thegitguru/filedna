import datetime
import hashlib
import html
import io
import json
import multiprocessing
import queue
import re
import struct
import time
import zipfile
from collections import Counter
from pathlib import Path

MAX_DECODER_OUTPUT_BYTES = 16 * 1024 ** 2
MAX_PDF_EMBEDDED_BYTES = 4 * 1024 ** 2
_DECODER_WAIT_INTERVAL = 0.1

try:
    from ..analyzers.checks import (
        EXECUTABLE_EXTS,
        SUSPICIOUS,
        build_summary,
        check_filename,
        check_hash_blocklist,
        deobfuscate_payloads,
        detect_c2pa,
        detect_parasitic_attachments,
        detect_xor_pe,
        entropy,
        entropy_profile,
        extract_iocs,
        favicon_hash,
        find_carvable_segments,
        fuzzy_hash,
        fuzzy_similarity,
        has_double_extension,
        hashes,
        identify,
        is_path_traversal,
        make_finding,
        map_mitre_attack,
        run_yara,
        scan_secrets,
        structure_checks,
    )
except ImportError:
    from src.filedna.analyzers.checks import (
    EXECUTABLE_EXTS,
    SUSPICIOUS,
    build_summary,
    check_filename,
    check_hash_blocklist,
    deobfuscate_payloads,
    detect_c2pa,
    detect_parasitic_attachments,
    detect_xor_pe,
    entropy,
    entropy_profile,
    extract_iocs,
    favicon_hash,
    find_carvable_segments,
    fuzzy_hash,
    fuzzy_similarity,
    has_double_extension,
    hashes,
    identify,
    is_path_traversal,
    make_finding,
    map_mitre_attack,
    run_yara,
    scan_secrets,
    structure_checks,
)


def _rva_to_offset(rva, section_headers):
    for virt_addr, virt_size, raw_ptr, raw_size in section_headers:
        span = max(virt_size, raw_size)
        if virt_addr <= rva < virt_addr + span:
            return raw_ptr + (rva - virt_addr)
    return None


def _read_cstr(data, offset, limit=256):
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", "replace")


def inspect_pe(data, findings=None):
    """Parse Windows PE header, per-section entropy, imported functions, and Authenticode signature presence."""
    try:
        if len(data) < 0x40:
            return {}
        off = struct.unpack_from("<I", data, 0x3C)[0]
        if off + 24 > len(data) or data[off:off + 4] != b"PE\0\0":
            return {}
        machine, num_sections, ts = struct.unpack_from("<HHI", data, off + 4)
        opt_size, characteristics = struct.unpack_from("<HH", data, off + 20)
        arch = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64"}.get(machine, hex(machine))
        built = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()

        opt_off = off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
        is_pe32_plus = magic == 0x20B

        # Data directories
        dd_off = opt_off + (112 if is_pe32_plus else 96)
        num_dd = struct.unpack_from("<I", data, opt_off + (108 if is_pe32_plus else 92))[0] if opt_off + 112 <= len(data) else 0

        import_rva = import_size = 0
        sec_rva = sec_size = 0
        if num_dd > 1 and dd_off + 16 <= len(data):
            import_rva, import_size = struct.unpack_from("<II", data, dd_off + 8)
        if num_dd > 4 and dd_off + 40 <= len(data):
            sec_rva, sec_size = struct.unpack_from("<II", data, dd_off + 32)

        signed = bool(sec_rva and sec_size)

        # Parse section headers
        sec_table_off = opt_off + opt_size
        sections_detail = []
        section_coords = []
        for i in range(min(num_sections, 96)):
            sh_off = sec_table_off + i * 40
            if sh_off + 40 > len(data):
                break
            raw_name = data[sh_off:sh_off + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
            virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, sh_off + 8)
            sec_chars = struct.unpack_from("<I", data, sh_off + 36)[0]
            section_coords.append((virt_addr, virt_size, raw_ptr, raw_size))
            sec_bytes = data[raw_ptr:raw_ptr + raw_size] if raw_ptr < len(data) else b""
            sec_ent = round(entropy(sec_bytes), 4) if sec_bytes else 0.0
            sections_detail.append({
                "name": raw_name,
                "virtual_size": virt_size,
                "raw_size": raw_size,
                "entropy": sec_ent,
                "characteristics": hex(sec_chars),
            })
            if findings is not None and sec_ent > 7.2 and raw_size > 512:
                findings.append(make_finding(
                    "medium",
                    f"High entropy PE section '{raw_name}'",
                    f"Section '{raw_name}' has entropy {sec_ent}, which may indicate packing or encryption.",
                ))

        # Parse Import Table
        imports = {}
        if import_rva and import_size:
            imp_off = _rva_to_offset(import_rva, section_coords)
            if imp_off is not None:
                idx = 0
                while imp_off + (idx + 1) * 20 <= len(data) and idx < 64:
                    ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, imp_off + idx * 20)
                    if not (ilt_rva or name_rva or iat_rva):
                        break
                    dll_name = _read_cstr(data, _rva_to_offset(name_rva, section_coords))
                    thunk_rva = ilt_rva or iat_rva
                    thunk_off = _rva_to_offset(thunk_rva, section_coords)
                    funcs = []
                    if thunk_off is not None:
                        entry_sz = 8 if is_pe32_plus else 4
                        fmt = "<Q" if is_pe32_plus else "<I"
                        ord_flag = 1 << 63 if is_pe32_plus else 1 << 31
                        t_idx = 0
                        while thunk_off + (t_idx + 1) * entry_sz <= len(data) and t_idx < 200:
                            val = struct.unpack_from(fmt, data, thunk_off + t_idx * entry_sz)[0]
                            if val == 0:
                                break
                            if val & ord_flag:
                                funcs.append(f"Ordinal#{val & 0xFFFF}")
                            else:
                                hint_off = _rva_to_offset(val & 0x7FFFFFFF, section_coords)
                                if hint_off is not None and hint_off + 2 < len(data):
                                    fn = _read_cstr(data, hint_off + 2)
                                    if fn:
                                        funcs.append(fn)
                            t_idx += 1
                    if dll_name:
                        imports[dll_name] = funcs
                    idx += 1

        if findings is not None and not signed:
            findings.append(make_finding(
                "low",
                "Unsigned Windows executable",
                "No Authenticode digital signature table was found in the PE security directory.",
            ))

        packers = []
        sec_names = {s["name"] for s in sections_detail}
        if "UPX0" in sec_names or "UPX1" in sec_names or b"UPX!" in data[:4096]:
            packers.append("UPX")
        if b"BSJB" in data:
            packers.append(".NET CLR")
        if b"Go build" in data or b"runtime.main" in data:
            packers.append("Go")
        if b"rustc/" in data:
            packers.append("Rust")
        if b"PyInstaller" in data or b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
            packers.append("PyInstaller")

        return {
            "architecture": arch,
            "sections": num_sections,
            "compile_time": built,
            "signed": signed,
            "packers_or_compilers": packers,
            "certificate_info": _parse_win_cert(data, sec_rva, sec_size) if signed else None,
            "sections_detail": sections_detail,
            "imports": imports,
        }
    except (struct.error, OverflowError, OSError, ValueError):
        return {}


def _parse_win_cert(data, sec_off, sec_size):
    """Parse WIN_CERTIFICATE header at file offset sec_off (Security Directory uses file offset, not RVA)."""
    if sec_off <= 0 or sec_off + 8 > len(data):
        return {"present": True}
    dw_len, w_rev, w_type = struct.unpack_from("<IHH", data, sec_off)
    cert_types = {1: "X.509", 2: "PKCS#7 SignedData", 3: "Reserved", 4: "TS Stack Signed"}
    return {
        "present": True,
        "length": dw_len,
        "revision": hex(w_rev),
        "type": cert_types.get(w_type, hex(w_type)),
    }


def inspect_elf(data):
    """Parse ELF header for class, endianness, type, machine, and section count."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return {}
    ei_class = {1: "ELF32", 2: "ELF64"}.get(data[4], f"Unknown({data[4]})")
    ei_data = "<" if data[5] == 1 else ">"
    e_type, e_machine = struct.unpack_from(ei_data + "HH", data, 16)
    type_map = {1: "Relocatable", 2: "Executable", 3: "Shared object", 4: "Core"}
    mach_map = {0x03: "x86", 0x3E: "x86-64", 0x28: "ARM", 0xB7: "AArch64", 0xF3: "RISC-V"}
    shnum = struct.unpack_from(ei_data + "H", data, 60 if data[4] == 2 and len(data) >= 62 else 48)[0]
    return {
        "class": ei_class,
        "endianness": "little" if ei_data == "<" else "big",
        "type": type_map.get(e_type, hex(e_type)),
        "machine": mach_map.get(e_machine, hex(e_machine)),
        "sections": shnum,
    }


def inspect_macho(data):
    """Parse Mach-O header for architecture, file type, and load command count."""
    if len(data) < 28:
        return {}
    magic = data[:4]
    if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        endian = ">"
    elif magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        endian = "<"
    else:
        return {}
    cputype, _, filetype, ncmds = struct.unpack_from(endian + "IIII", data, 4)
    cpu_map = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64"}
    ft_map = {1: "Object", 2: "Executable", 6: "Dylib", 8: "Bundle"}
    return {
        "architecture": cpu_map.get(cputype, hex(cputype)),
        "file_type": ft_map.get(filetype, hex(filetype)),
        "load_commands": ncmds,
    }


def inspect_eml(data, findings):
    """Parse .eml headers, authentication results, and attachments."""
    import email
    from email import policy
    msg = email.message_from_bytes(data, policy=policy.default)
    from_hdr = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    if reply_to and from_hdr and reply_to.lower() not in from_hdr.lower():
        findings.append(make_finding(
            "medium",
            "Email Reply-To mismatch",
            f"Reply-To ({reply_to}) differs from From ({from_hdr}).",
        ))
    attachments = []
    for part in msg.walk():
        if part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": part.get_filename() or "attachment.bin",
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
    return {
        "from": from_hdr,
        "to": str(msg.get("To", "")),
        "subject": str(msg.get("Subject", "")),
        "reply_to": reply_to,
        "auth_results": str(msg.get("Authentication-Results", "")),
        "received_hops": len(msg.get_all("Received", [])),
        "attachments": attachments,
    }


def inspect_capabilities(data):
    """Run optional FLARE capa capability detection on PE/ELF binaries if flare-capa is installed."""
    try:
        import capa.main  # type: ignore
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            tf.write(data)
            tmp = Path(tf.name)
        try:
            rules = capa.main.get_rules([])
            extractor = capa.main.get_extractor(tmp, "auto", "auto", capa.main.BACKEND_VIV, [], False)
            capabilities, _ = capa.main.find_capabilities(rules, extractor)
            return sorted(capabilities.keys())[:50]
        finally:
            tmp.unlink(missing_ok=True)
    except ImportError:
        return None
    except Exception:
        return None


def inspect_mp4(data):
    """Parse MP4/MOV/HEIC ftyp and mvhd atoms for brand, timestamps, and duration."""
    info = {}
    if len(data) >= 16 and data[4:8] == b"ftyp":
        size = int.from_bytes(data[0:4], "big")
        info["major_brand"] = data[8:12].decode("ascii", "replace").strip()
        brands = []
        for off in range(16, min(size, len(data), 64), 4):
            b = data[off:off + 4].decode("ascii", "replace").strip()
            if b:
                brands.append(b)
        if brands:
            info["compatible_brands"] = brands
    mvhd_pos = data.find(b"mvhd")
    if mvhd_pos >= 4 and mvhd_pos + 24 <= len(data):
        ver = data[mvhd_pos + 4]
        if ver == 0 and mvhd_pos + 24 <= len(data):
            ctime, mtime, timescale, duration = struct.unpack_from(">IIII", data, mvhd_pos + 8)
            epoch = datetime.datetime(1904, 1, 1, tzinfo=datetime.timezone.utc)
            if ctime:
                info["creation_time"] = (epoch + datetime.timedelta(seconds=ctime)).isoformat()
            if mtime:
                info["modification_time"] = (epoch + datetime.timedelta(seconds=mtime)).isoformat()
            if timescale:
                info["duration_seconds"] = round(duration / timescale, 2)
    return info


def inspect_pcap(data, kind):
    """Parse PCAP/PCAPNG capture summary (uses dpkt if installed, else header summary)."""
    info = {"format": kind, "bytes": len(data)}
    try:
        import dpkt  # type: ignore
        reader = dpkt.pcapng.Reader(io.BytesIO(data)) if "PCAPNG" in kind else dpkt.pcap.Reader(io.BytesIO(data))
        count = 0
        for _ts, _buf in reader:
            count += 1
            if count >= 5000:
                break
        info["packets_sampled"] = count
    except ImportError:
        info["note"] = "Install dpkt (see requirements-forensics.txt) for packet-level parsing."
    except Exception:
        pass
    return info


def inspect_lnk(data, findings):
    """Extract target/UNC paths and command-line arguments from Windows .lnk shortcuts."""
    ascii_paths = [m.group(0).decode("ascii", "replace") for m in re.finditer(rb"(?:[A-Za-z]:\\|\\\\)[^\x00\r\n]{3,200}", data)]
    utf16_paths = [m.group(0).decode("utf-16-le", "replace") for m in re.finditer(rb"(?:[A-Za-z]\x00:\x00\\\x00|\\\x00\\\x00)(?:[^\x00]\x00){3,200}", data)]
    paths = list(dict.fromkeys(ascii_paths + utf16_paths))[:20]
    if any(p.startswith("\\\\") for p in paths):
        findings.append(make_finding("high", "LNK references UNC network path", f"Shortcut references remote UNC path: {paths[0]}"))
    return {"paths": paths}


def inspect_ole2(data, findings):
    """Scan Legacy Office (OLE2) container for macro indicators and external links."""
    has_vba = any(m in data for m in (b"_VBA_PROJECT", b"VBA\x00", b"Macros\x00"))
    if has_vba:
        findings.append(make_finding(
            "high",
            "Legacy Office VBA macros",
            "OLE2 document contains VBA macro storage indicators (_VBA_PROJECT/Macros).",
        ))
    ext_urls = re.findall(rb"https?://[^\s\"'<>\x00-\x1f]{4,180}", data)
    if ext_urls:
        findings.append(make_finding(
            "medium",
            "External URLs in OLE2 document",
            f"OLE2 document contains {len(ext_urls)} external URL(s).",
        ))
    return {
        "has_vba_macros": has_vba,
        "external_url_count": len(ext_urls),
    }


def inspect_pdf(data, report, findings):
    """Extract bounded PDF metadata and text while recording malformed-object failures."""
    from pypdf import PdfReader

    def warn(title, message):
        findings.append(make_finding("low", title, message))

    try:
        pdf = PdfReader(io.BytesIO(data), strict=False)
    except Exception as exc:
        report["PDF"] = {"status": "unreadable"}
        warn("PDF parsing failed", f"PDF parser could not read this document: {type(exc).__name__}: {str(exc)[:200]}")
        return

    try:
        encrypted = bool(pdf.is_encrypted)
    except Exception as exc:
        report["PDF"] = {"status": "unreadable"}
        warn("PDF encryption check failed", f"Could not determine whether the PDF is encrypted: {type(exc).__name__}: {str(exc)[:200]}")
        return

    report["PDF"] = {"encrypted": encrypted}
    if encrypted:
        findings.append(make_finding(
            "medium",
            "Encrypted PDF",
            "The PDF is encrypted, so page contents and metadata were not extracted.",
        ))
        return

    try:
        pages = pdf.pages
        page_count = len(pages)
        report["PDF"]["pages"] = page_count
    except Exception as exc:
        pages = []
        page_count = 0
        warn("PDF page tree could not be read", f"Could not enumerate PDF pages: {type(exc).__name__}: {str(exc)[:200]}")

    try:
        report["PDF"]["metadata"] = {
            str(key): str(value)[:4096] for key, value in (pdf.metadata or {}).items()
        }
    except Exception as exc:
        warn("PDF metadata could not be read", f"Could not extract PDF metadata: {type(exc).__name__}: {str(exc)[:200]}")

    previews = []
    for index in range(min(page_count, 30)):
        try:
            text = pages[index].extract_text() or "[No selectable text]"
        except Exception as exc:
            text = "[Text extraction failed]"
            warn(
                "PDF page text extraction failed",
                f"Could not extract text from PDF page {index + 1}: {type(exc).__name__}: {str(exc)[:200]}",
            )
        previews.append(f"Page {index + 1}\n{text[:6000]}")
    report["PDF text preview"] = "\n\n".join(previews)

    try:
        root = pdf.trailer["/Root"].get_object()
        names = root.get("/Names")
        if names is not None:
            names_dict = names.get_object()
            embedded_files = names_dict.get("/EmbeddedFiles")
            if embedded_files is not None:
                file_names = embedded_files.get_object().get("/Names", [])
                for index in range(0, min(len(file_names), 200), 2):
                    try:
                        filename = str(file_names[index])
                        file_spec = file_names[index + 1].get_object()
                        embedded_stream = file_spec.get("/EF", {}).get("/F").get_object()
                        raw = getattr(embedded_stream, "_data", None)
                        if not isinstance(raw, bytes):
                            warn(
                                "PDF embedded file not inspected",
                                f"Embedded PDF file '{filename[:120]}' had no bounded raw stream available.",
                            )
                            continue
                        if len(raw) > MAX_PDF_EMBEDDED_BYTES:
                            warn(
                                "PDF embedded file truncated",
                                f"Embedded PDF file '{filename[:120]}' exceeds the {MAX_PDF_EMBEDDED_BYTES // (1024 * 1024)} MiB inspection limit.",
                            )
                            continue
                        report.setdefault("PDF embedded files", []).append({
                            "filename": filename,
                            "size": len(raw),
                            "sha256": hashlib.sha256(raw).hexdigest(),
                        })
                    except Exception as exc:
                        warn(
                            "PDF embedded file could not be read",
                            f"Could not inspect an embedded PDF file: {type(exc).__name__}: {str(exc)[:200]}",
                        )
                if len(file_names) > 200:
                    warn("PDF embedded-file inventory truncated", "Only the first 100 embedded PDF files were inspected.")
    except Exception as exc:
        warn(
            "PDF embedded-file inspection failed",
            f"Could not inspect the PDF embedded-file tree: {type(exc).__name__}: {str(exc)[:200]}",
        )


def looks_like_eml(data):
    """Recognize common RFC 5322 header layouts without relying on a fixed first header."""
    from email.parser import BytesHeaderParser
    from email import policy

    sample = data[:65536]
    separator = re.search(rb"\r?\n\r?\n", sample)
    header = sample[:separator.start()] if separator else sample
    if not header:
        return False
    normalized = re.sub(rb"\r?\n", b"\r\n", header) + b"\r\n\r\n"
    message = BytesHeaderParser(policy=policy.default).parsebytes(normalized)
    names = {name.lower() for name, _ in message.items()}
    strong_headers = {
        "received", "return-path", "mime-version", "message-id",
        "authentication-results", "dkim-signature", "arc-seal",
        "arc-message-signature", "arc-authentication-results", "delivered-to",
    }
    common_headers = {
        "from", "to", "cc", "bcc", "subject", "date", "sender",
        "reply-to", "content-type", "content-transfer-encoding",
    }
    return bool(names & strong_headers) or len(names & common_headers) >= 2


def archive(data, report, findings, depth=0, max_depth=3):
    """Inspect ZIP/Office archive entries for traversal, zip bombs, executables, encrypted entries, and external links."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        entries = report["Archive inventory"] = []
        budget = 16 * 1024 ** 2
        infos = z.infolist()
        total_uncompressed = sum(i.file_size for i in infos)
        total_compressed = sum(max(i.compress_size, 1) for i in infos)
        report["Archive summary"] = dict(
            entries=len(infos),
            uncompressed=total_uncompressed,
            comment=z.comment[:512].decode(errors="replace"),
        )
        if len(infos) > 2000:
            findings.append(make_finding(
                "low",
                "Large archive inventory truncated",
                "Archive contains more than 2,000 entries; inventory was limited to the first 2,000.",
            ))
        if total_uncompressed > 100 * 1024 ** 2 or (total_uncompressed > 10 * 1024 ** 2 and total_uncompressed / total_compressed > 100):
            findings.append(make_finding(
                "high",
                "Potential zip bomb",
                f"Archive expands to {total_uncompressed:,} bytes (ratio {total_uncompressed / total_compressed:.1f}:1).",
            ))

        text = []
        external_links = []
        encrypted_count = 0
        crc_error_count = 0
        traversal_hits = []
        exec_hits = []

        for i in infos[:2000]:
            name = i.filename
            record = dict(
                name=name[:512],
                size=i.file_size,
                compressed=i.compress_size,
                crc32="%08x" % i.CRC,
                modified=i.date_time,
                method=i.compress_type,
            )
            entries.append(record)

            if is_path_traversal(name):
                traversal_hits.append(name[:120])
                record["status"] = "Path traversal"

            if has_double_extension(name):
                findings.append(make_finding(
                    "high",
                    "Double extension in archive",
                    f"Archive entry '{name[:120]}' pairs a decoy extension with an executable extension.",
                ))

            if Path(name).suffix.lower() in EXECUTABLE_EXTS:
                exec_hits.append(name[:120])

            if name.lower().endswith("vbaproject.bin"):
                findings.append(make_finding(
                    "high",
                    "VBA macro project present",
                    f"Office archive contains '{name[:120]}', which can execute VBA macros.",
                ))

            if i.is_dir():
                continue
            if i.flag_bits & 1:
                record["status"] = "Encrypted"
                encrypted_count += 1
                continue
            if i.file_size > min(budget, 4 * 1024 ** 2) or i.compress_type not in (0, 8):
                record["status"] = "Skipped due to size or compression method"
                continue
            budget -= i.file_size
            try:
                raw = z.read(i)
                record["sha256"] = hashlib.sha256(raw).hexdigest()
                raw_kind = identify(raw)[0]
                record["type"] = raw_kind
                if raw_kind in ("Windows executable (PE)", "Linux executable (ELF)") and name[:120] not in exec_hits:
                    exec_hits.append(name[:120])
                if raw_kind == "ZIP container" and depth < max_depth and name.lower().endswith(".zip"):
                    nested_rep = {}
                    try:
                        archive(raw, nested_rep, findings, depth=depth + 1, max_depth=max_depth)
                        record["nested_entries"] = nested_rep.get("Archive summary", {}).get("entries", 0)
                    except Exception:
                        pass

                if name.lower().endswith(".rels"):
                    rels_text = raw.decode("utf-8", "replace")
                    for rm in re.finditer(r"<Relationship\b([^>]+)>", rels_text, re.I):
                        attrs = rm.group(1)
                        target_m = re.search(r'Target="([^"]+)"', attrs, re.I)
                        mode_m = re.search(r'TargetMode="([^"]+)"', attrs, re.I)
                        type_m = re.search(r'Type="([^"]+)"', attrs, re.I)
                        if target_m and ((mode_m and mode_m.group(1).lower() == "external") or re.match(r"^(?:https?|file|mhtml|ms-msdt):|^\\\\", target_m.group(1), re.I)):
                            rel_type = type_m.group(1).rsplit("/", 1)[-1] if type_m else "unknown"
                            external_links.append({
                                "source": name,
                                "type": rel_type,
                                "target": target_m.group(1)[:300],
                            })

                if name.endswith(".xml") and name.startswith(("word/", "ppt/slides/", "xl/", "docProps/", "content.xml")):
                    value = html.unescape(re.sub(r"<[^<>]*>", " ", raw.decode("utf8", "replace")))
                    value = " ".join(value.split())
                    if value:
                        text.append(name + "\n" + value)
            except zipfile.BadZipFile as e:
                message = str(e)
                if "Bad CRC-32" in message:
                        record["status"] = "CRC mismatch"
                        crc_error_count += 1
                else:
                        record["status"] = message[:300]
            except Exception as e:
                record["status"] = str(e)

        report["Archive summary"]["crc_errors"] = crc_error_count
        if crc_error_count:
            findings.append(make_finding(
                "high",
                "ZIP CRC mismatch",
                f"Archive contains {crc_error_count} entr{'y' if crc_error_count == 1 else 'ies'} with a CRC-32 mismatch.",
            ))
        if traversal_hits:
            findings.append(make_finding(
                "high",
                "Path traversal in archive",
                f"Archive contains {len(traversal_hits)} entry path(s) with '..' or absolute paths (e.g. {traversal_hits[0]}).",
            ))
        if exec_hits:
            findings.append(make_finding(
                "high",
                "Executable inside archive",
                f"Archive contains {len(exec_hits)} executable file(s) (e.g. {exec_hits[0]}).",
            ))
        if encrypted_count:
            findings.append(make_finding(
                "medium",
                "Encrypted archive entries",
                f"Archive contains {encrypted_count} encrypted entr{'y' if encrypted_count == 1 else 'ies'} whose contents could not be inspected.",
            ))
        if external_links:
            report["Office external links"] = external_links
            has_template = any("template" in l["type"].lower() for l in external_links)
            findings.append(make_finding(
                "high" if has_template else "medium",
                "Office external links or remote template" if has_template else "Office external links",
                f"Office document references {len(external_links)} external target(s), such as {external_links[0]['target']}.",
            ))
        if text:
            report["Office XML text preview"] = "\n\n".join(text)[:200000]


def details(data, kind, r, findings):
    stream = io.BytesIO(data)
    if kind == "ZIP container":
        archive(data, r, findings)
    elif kind == "Windows executable (PE)":
        r["PE header"] = inspect_pe(data, findings)
        caps = inspect_capabilities(data)
        if caps:
            r["Capabilities (capa)"] = caps
    elif kind == "Linux executable (ELF)":
        r["ELF header"] = inspect_elf(data)
        caps = inspect_capabilities(data)
        if caps:
            r["Capabilities (capa)"] = caps
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        r["Mach-O header"] = inspect_macho(data)
    elif kind == "Windows Shortcut (LNK)":
        r["LNK"] = inspect_lnk(data, findings)
    elif kind == "Legacy Office (OLE2)":
        r["OLE2"] = inspect_ole2(data, findings)
    elif kind in ("PCAP capture", "PCAPNG capture"):
        r["PCAP"] = inspect_pcap(data, kind)
    elif kind == "PDF document":
        inspect_pdf(data, r, findings)
    elif "image" in kind or data[:4] in (b"II*\0", b"MM\0*") or data[8:12] == b"WEBP":
        if kind == "PNG image" and len(data) >= 24:
            r["PNG dimensions"] = struct.unpack(">II", data[16:24])
        from PIL import Image, ExifTags
        with Image.open(stream) as im:
            r["Image"] = {
                "format": im.format,
                "width": im.width,
                "height": im.height,
                "mode": im.mode,
                "metadata": {k: str(v)[:2048] for k, v in im.info.items() if not isinstance(v, bytes)},
            }
            tags = im.getexif()
            for group in [tags, tags.get_ifd(34665) if 34665 in tags else {}]:
                for k, v in group.items():
                    if isinstance(v, bytes):
                        v_str = v.decode("ascii") if all(32 <= b < 127 for b in v) else f"<binary {len(v)} bytes>"
                    else:
                        v_str = str(v)[:2048]
                    r.setdefault("EXIF", {})[ExifTags.TAGS.get(k, str(k))] = v_str
            if 34853 in tags:
                import math

                def _safe_num(val):
                    try:
                        if hasattr(val, "denominator") and val.denominator == 0:
                            return None
                        f = float(val)
                        return f if math.isfinite(f) else None
                    except (TypeError, ValueError, ZeroDivisionError):
                        return None

                def _decode_bytes(val):
                    if isinstance(val, (bytes, bytearray)):
                        cleaned = bytes(val).replace(b"\x00", b"").strip()
                        if not cleaned:
                            return "Not available"
                        if cleaned.startswith(b"ASCII"):
                            cleaned = cleaned[5:].strip()
                        txt = cleaned.decode("utf-8", errors="ignore").strip()
                        return txt if txt and all(32 <= ord(c) < 127 for c in txt) else cleaned.hex(" ")
                    s = str(val).strip()
                    return s if s else "Not available"

                def _structured_raw(val):
                    if isinstance(val, (bytes, bytearray)):
                        b = bytes(val)
                        return {
                            "type": "bytes",
                            "length": len(b),
                            "hex": b.hex(" ") if b else "",
                            "all_zero": not any(b),
                        }
                    if isinstance(val, (tuple, list)):
                        return [_structured_raw(x) for x in val]
                    if hasattr(val, "numerator") and hasattr(val, "denominator"):
                        if val.denominator == 0:
                            return {"type": "rational", "numerator": int(val.numerator), "denominator": 0, "valid": False}
                        f = _safe_num(val)
                        if f is None:
                            return {"type": "rational", "valid": False}
                        return {"type": "rational", "numerator": int(val.numerator), "denominator": int(val.denominator), "value": f, "valid": True}
                    if isinstance(val, float):
                        return val if math.isfinite(val) else {"type": "float", "valid": False}
                    if isinstance(val, str):
                        return val if val.strip() else {"type": "string", "status": "empty"}
                    return str(val)

                raw_gps_ifd = tags.get_ifd(34853)
                gps_out = {}
                raw_gps = {}
                for k, v in raw_gps_ifd.items():
                    label = ExifTags.GPSTAGS.get(k, str(k))
                    raw_gps[label] = _structured_raw(v)
                    if label == "GPSAltitudeRef":
                        if v in (b"\x00", 0, b"0"):
                            gps_out[label] = "Above sea level"
                        elif v in (b"\x01", 1, b"1"):
                            gps_out[label] = "Below sea level"
                        else:
                            gps_out[label] = _decode_bytes(v)
                    elif label == "GPSProcessingMethod":
                        gps_out[label] = _decode_bytes(v)
                    elif label in ("GPSLatitude", "GPSLongitude", "GPSTimeStamp") and isinstance(v, (tuple, list)):
                        nums = [_safe_num(x) for x in v]
                        if any(n is None for n in nums) or len(nums) != 3:
                            gps_out[label] = "Not available"
                        elif label == "GPSTimeStamp":
                            gps_out[label] = f"{int(nums[0]):02d}:{int(nums[1]):02d}:{nums[2]:05.2f} UTC"
                        else:
                            gps_out[label] = f"{nums[0]:.0f}° {nums[1]:.0f}' {nums[2]:.4f}\""
                    elif label == "GPSAltitude":
                        alt = _safe_num(v)
                        gps_out[label] = f"{alt:.2f} m" if alt is not None else "Not available"
                    elif label in ("GPSLatitudeRef", "GPSLongitudeRef", "GPSDateStamp"):
                        gps_out[label] = _decode_bytes(v)
                    else:
                        gps_out[label] = _decode_bytes(v) if isinstance(v, (bytes, bytearray)) else (str(v) if _safe_num(v) is not None or not isinstance(v, float) else "Not available")

                lat_dms = raw_gps_ifd.get(2)
                lat_ref = _decode_bytes(raw_gps_ifd.get(1, "")).upper()
                lon_dms = raw_gps_ifd.get(4)
                lon_ref = _decode_bytes(raw_gps_ifd.get(3, "")).upper()
                has_valid_coords = False
                if isinstance(lat_dms, (tuple, list)) and isinstance(lon_dms, (tuple, list)) and len(lat_dms) == 3 and len(lon_dms) == 3:
                    ln = [_safe_num(x) for x in lat_dms]
                    gn = [_safe_num(x) for x in lon_dms]
                    if all(x is not None for x in ln + gn) and lat_ref in ("N", "S") and lon_ref in ("E", "W"):
                        lat_dec = ln[0] + ln[1] / 60.0 + ln[2] / 3600.0
                        lon_dec = gn[0] + gn[1] / 60.0 + gn[2] / 3600.0
                        if lat_ref == "S":
                            lat_dec = -lat_dec
                        if lon_ref == "W":
                            lon_dec = -lon_dec
                        if abs(lat_dec) <= 90 and abs(lon_dec) <= 180:
                            gps_out["Latitude"] = round(lat_dec, 6)
                            gps_out["Longitude"] = round(lon_dec, 6)
                            has_valid_coords = True

                if not has_valid_coords:
                    gps_out["Status"] = "GPS metadata exists, but no valid location information is available."
                r["GPS"] = gps_out
                r["Raw GPS metadata"] = raw_gps
            try:
                from ..imaging.intelligence import build_camera_intelligence
            except ImportError:
                from src.filedna.imaging.intelligence import build_camera_intelligence
            r["Camera Intelligence"] = build_camera_intelligence(
                im, data, exif_dict=r.get("EXIF", {}), gps_dict=r.get("GPS", {})
            )
            try:
                from ..imaging.engines import detect_engines
            except ImportError:
                from src.filedna.imaging.engines import detect_engines
            r["Extraction engines"] = detect_engines()
            if im.format == "JPEG" and hasattr(im, "applist"):
                for marker, payload in im.applist:
                    if marker == "APP1" and b"\xff\xd8\xff" in payload:
                        t_start = payload.find(b"\xff\xd8\xff")
                        try:
                            with Image.open(io.BytesIO(payload[t_start:])) as thumb:
                                tw, th = thumb.size
                                r["EXIF thumbnail"] = {"width": tw, "height": th}
                                if tw and th and im.width and im.height:
                                    if abs((tw / th) - (im.width / im.height)) > 0.15:
                                        findings.append(make_finding(
                                            "medium",
                                            "EXIF thumbnail aspect-ratio mismatch",
                                            f"Embedded EXIF thumbnail ({tw}x{th}) aspect ratio differs from main image ({im.width}x{im.height}).",
                                        ))
                        except Exception:
                            pass
                        break
    elif kind == "ICO icon":
        r["Favicon hash (Shodan)"] = favicon_hash(data)
    elif kind == "MP4/MOV/HEIC media":
        r["Media container"] = inspect_mp4(data)
    elif data[8:12] == b"WAVE":
        import wave
        with wave.open(stream) as w:
            frames = w.readframes(min(w.getnframes(), 65536))
            lsb_ratio = round(sum(b & 1 for b in frames) / max(len(frames), 1), 4) if frames else 0.5
            r["Audio"] = dict(
                channels=w.getnchannels(),
                rate=w.getframerate(),
                bits=w.getsampwidth() * 8,
                seconds=w.getnframes() / w.getframerate(),
                lsb_ones_ratio=lsb_ratio,
            )
    elif kind == "SQLite database" and len(data) >= 100:
        r["Database header"] = dict(
            page_size=int.from_bytes(data[16:18], "big") or 65536,
            pages=int.from_bytes(data[28:32], "big"),
            encoding=int.from_bytes(data[56:60], "big"),
        )
        try:
            import sqlite3, tempfile
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
                tf.write(data)
                tmp_db = Path(tf.name)
            try:
                conn = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True)
                tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                conn.close()
                r["Database tables"] = tables[:100]
            finally:
                tmp_db.unlink(missing_ok=True)
        except Exception:
            pass
    elif kind == "Text" or data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        preview = data[:200000].decode(encoding, "replace")
        r["Text preview"] = preview
        if looks_like_eml(data):
            r["Email"] = inspect_eml(data, findings)
        if "<svg" in preview.lower():
            svg_hits = [k for k in ("<script", "onload=", "onerror=", "xlink:href=\"http") if k in preview.lower()]
            if svg_hits:
                findings.append(make_finding("high", "Active script/link in SVG", f"SVG contains potentially active content: {', '.join(svg_hits)}."))
        secrets_found = scan_secrets(data)
        if secrets_found:
            r["Secrets detected"] = secrets_found
            findings.append(make_finding("high", "Potential secret/credential detected", f"Found {len(secrets_found)} potential secret(s) (e.g. {secrets_found[0]['type']})."))
        if "-----BEGIN CERTIFICATE-----" in preview:
            certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", preview, re.S)
            r["Certificate"] = {"pem_blocks": len(certs), "sha256": hashlib.sha256(data).hexdigest()}
    else:
        findings.append(make_finding(
            "low",
            "Generic byte analysis only",
            "No specialized format decoder is available for this file type.",
        ))


def _decoder_worker(data, kind, queue, mem_limit_mb=512):
    """Run format decoders in an isolated child process with optional memory limit."""
    try:
        memory_warning = None
        try:
            import resource
            limit_bytes = mem_limit_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, limit_bytes))
        except ImportError:
            memory_warning = "Address-space memory limits are unavailable on this platform."
        except (ValueError, OSError) as exc:
            memory_warning = f"Address-space memory limit could not be applied: {str(exc)[:150]}"

        r = {}
        findings = []
        if memory_warning:
            findings.append(make_finding("low", "Decoder memory limit unavailable", memory_warning))
        try:
            details(data, kind, r, findings)
        except ImportError as exc:
            findings.append(make_finding(
                "low",
                "Optional decoder unavailable",
                f"Optional decoder unavailable: {exc}.",
            ))
        except Exception as exc:
            findings.append(make_finding(
                "low",
                "Partial decoding",
                f"Format decoder stopped early: {str(exc)[:200]}.",
            ))

        if data.startswith((b"\xff\xd8", b"\x89PNG", b"GIF8", b"BM", b"P6", b"P3", b"II*", b"MM\x00*")) or data[8:12] == b"WEBP":
            try:
                try:
                    from ..imaging import photo
                except ImportError:
                    from src.filedna.imaging import photo
                r.update(photo.describe(data))
            except Exception as exc:
                findings.append(make_finding(
                    "low",
                    "Photo tools unavailable",
                    f"Photo analysis skipped: {str(exc)[:150]}.",
                ))
        queue.put(_encode_decoder_result(r, findings))
    except Exception as exc:
        queue.put(_encode_decoder_result(
            {},
            [make_finding("low", "Decoder worker error", str(exc)[:200])],
        ))


def _encode_decoder_result(report, findings):
    """Encode worker output as bounded JSON for predictable process IPC."""
    encoder = json.JSONEncoder(ensure_ascii=True, separators=(",", ":"))
    chunks = []
    size = 0
    try:
        for chunk in encoder.iterencode((report, findings)):
            encoded = chunk.encode("utf-8")
            size += len(encoded)
            if size > MAX_DECODER_OUTPUT_BYTES:
                return json.dumps(({}, [make_finding(
                    "medium",
                    "Decoder output limit exceeded",
                    f"Decoder output exceeded the {MAX_DECODER_OUTPUT_BYTES // (1024 * 1024)} MiB limit; decoded details were omitted.",
                )]), separators=(",", ":")).encode("utf-8")
            chunks.append(encoded)
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        return json.dumps(({}, [make_finding(
            "low",
            "Decoder output could not be serialized",
            f"Decoded details could not be transferred: {str(exc)[:150]}",
        )]), separators=(",", ":")).encode("utf-8")
    return b"".join(chunks)


def _decoder_process_methods():
    available = multiprocessing.get_all_start_methods()
    methods = ["spawn"]
    if "forkserver" in available:
        methods.append("forkserver")
    return [method for method in methods if method in available]


def _stop_decoder_process(proc):
    if proc.is_alive():
        try:
            proc.terminate()
        except (OSError, ValueError):
            pass
        proc.join(timeout=1)
    if proc.is_alive():
        try:
            proc.kill()
        except (OSError, ValueError):
            pass
        proc.join(timeout=1)
    if proc.is_alive():
        raise RuntimeError("Decoder process could not be stopped.")


def _decoder_failure(title, reason, severity="low"):
    return {}, [make_finding(severity, title, reason)]


def run_isolated_decode(data, kind, timeout=10, mem_limit_mb=512):
    """Execute decoders in a separate process with time and memory limits."""
    if timeout <= 0:
        raise ValueError("Decoder timeout must be greater than zero.")
    if mem_limit_mb <= 0:
        raise ValueError("Decoder memory limit must be greater than zero.")

    deadline = time.monotonic() + timeout
    start_errors = []
    methods = _decoder_process_methods()
    for method_index, method in enumerate(methods):
        process_queue = None
        proc = None
        try:
            ctx = multiprocessing.get_context(method)
            process_queue = ctx.Queue()
            proc = ctx.Process(target=_decoder_worker, args=(data, kind, process_queue, mem_limit_mb))
            proc.start()
        except (AssertionError, ImportError, OSError, RuntimeError, ValueError) as exc:
            start_errors.append(f"{method}: {str(exc)[:150]}")
            if proc is not None:
                proc.close()
            if process_queue is not None:
                process_queue.close()
                process_queue.join_thread()
            continue

        payload = None
        queue_error = None
        timed_out = False
        try:
            while payload is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                try:
                    payload = process_queue.get(timeout=min(_DECODER_WAIT_INTERVAL, remaining))
                except queue.Empty:
                    if proc.exitcode is not None:
                        break
                except (EOFError, OSError, ValueError) as exc:
                    queue_error = str(exc)[:150]
                    break

            if payload is not None:
                proc.join(timeout=max(0, deadline - time.monotonic()))
                if proc.is_alive():
                    timed_out = True
            elif not proc.is_alive():
                proc.join(timeout=0)

            if timed_out:
                _stop_decoder_process(proc)
                return _decoder_failure(
                    "Decoder timed out",
                    f"Format decoder exceeded the {timeout}s time limit and was terminated.",
                    "medium",
                )
            if proc.exitcode not in (0, None):
                reason = f"{method} exited with status {proc.exitcode}."
                if method_index + 1 < len(methods) and time.monotonic() < deadline:
                    start_errors.append(reason)
                    continue
                return _decoder_failure("Decoder process failed", "; ".join(start_errors + [reason]))
            if queue_error:
                return _decoder_failure("Decoder IPC failed", f"Could not receive decoder output: {queue_error}.")
            if payload is None:
                reason = f"{method} exited with status {proc.exitcode} without returning a result."
                if method_index + 1 < len(methods) and time.monotonic() < deadline:
                    start_errors.append(reason)
                    continue
                return _decoder_failure("Decoder exited without output", "; ".join(start_errors + [reason]))
            if not isinstance(payload, bytes) or len(payload) > MAX_DECODER_OUTPUT_BYTES:
                return _decoder_failure("Invalid decoder output", "Worker returned an invalid or oversized result.")
            try:
                result = json.loads(payload)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return _decoder_failure("Invalid decoder output", f"Worker returned malformed JSON: {str(exc)[:150]}")
            if (
                not isinstance(result, list)
                or len(result) != 2
                or not isinstance(result[0], dict)
                or not isinstance(result[1], list)
            ):
                return _decoder_failure("Invalid decoder output", "Worker returned an unexpected result shape.")
            return result[0], result[1]
        finally:
            if proc is not None:
                if proc.is_alive():
                    _stop_decoder_process(proc)
                if proc.exitcode is not None:
                    proc.close()
            if process_queue is not None:
                process_queue.close()
                process_queue.join_thread()

    reason = "; ".join(start_errors) or "No supported process start method is available."
    return _decoder_failure(
        "Decoder isolation unavailable",
        f"Decoding was skipped because a worker process could not be started ({reason}).",
        "medium",
    )


def inspect(data, name, rules_dir=None, rules_text=None, isolate=False, av_scan=False):
    """Inspect file bytes and return a structured analysis report."""
    kind, exts = identify(data)
    findings = []
    check_filename(name, exts, findings)
    structure_checks(data, kind, findings)

    c2pa = detect_c2pa(data, kind)
    if c2pa:
        findings.append(make_finding(
            "low",
            "Content Credentials (C2PA) present (unverified)",
            c2pa["note"],
        ))

    hits = [s.decode() for s in SUSPICIOUS if re.search(re.escape(s), data, re.I)]
    if hits:
        findings.append(make_finding(
            "medium",
            "Suspicious keywords detected",
            "Matched review keywords: " + ", ".join(hits) + ".",
        ))

    yara_results = run_yara(data, rules_dir=rules_dir, rules_text=rules_text)
    yara_matches = [result for result in yara_results if "rule" in result and "error" not in result]
    yara_diagnostics = [result for result in yara_results if "error" in result]
    if yara_matches:
        rule_names = ", ".join(m["rule"] for m in yara_matches)
        findings.append(make_finding(
            "high",
            "YARA rule match",
            f"Matched custom YARA rule(s): {rule_names}.",
        ))
    coverage_unavailable = []
    if yara_diagnostics:
        by_source = {}
        for item in yara_diagnostics:
            src_name = item.get("source", "unknown")
            by_source.setdefault(src_name, [])
            if item.get("rule"):
                by_source[src_name].append(item["rule"])
        skipped_parts = [
            f"{src} ({', '.join(rules)})" if rules else src
            for src, rules in by_source.items()
        ]
        total_skipped = len(yara_diagnostics)
        coverage_unavailable.append(
            f"Full YARA engine (yara-python) is not installed, so {total_skipped} rule(s) using advanced YARA syntax were skipped: {'; '.join(skipped_parts)}. Run FileDNA locally with yara-python for full rule evaluation."
        )

    try:
        from .. import __version__ as _filedna_version
    except ImportError:
        _filedna_version = "1.0.1"

    from datetime import datetime, timezone
    counts = Counter(data)
    r = {
        "Overview": dict(
            filename=name,
            detected=kind,
            bytes=len(data),
            entropy=round(entropy(data), 4),
            distinct_bytes=len(counts),
            first_bytes=data[:32].hex(" "),
            last_bytes=data[-32:].hex(" "),
            filedna_version=_filedna_version,
            generated_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
        "Coverage": {
            "status": "Partial" if coverage_unavailable else "Complete",
            "unavailable": coverage_unavailable,
            "skipped_rules_count": len(yara_diagnostics),
        },
        "Observations": findings,
        "Summary": build_summary(findings),
        "Hashes": {**hashes(data, ("sha256", "sha512", "sha1", "md5", "blake2b")), "fuzzy": fuzzy_hash(data)},
        "Indicators": extract_iocs(data, 100),
    }
    if check_hash_blocklist(r["Hashes"]["sha256"]):
        findings.append(make_finding(
            "high",
            "Prohibited hash blocklist match",
            "File SHA-256 matched an entry in the local prohibited-content blocklist.",
        ))
    if c2pa:
        r["Content Credentials (C2PA)"] = c2pa
    if yara_matches:
        r["YARA matches"] = yara_matches
    if yara_diagnostics:
        r["YARA diagnostics"] = yara_diagnostics

    carvable = find_carvable_segments(data, kind)
    if carvable:
        r["Extracted segments"] = carvable
        parasitic = detect_parasitic_attachments(data, kind, carvable)
        if parasitic:
            r["Parasitic attachments"] = parasitic
            findings.append(make_finding(
                "high",
                "Parasitic attachment detected",
                f"Detected {len(parasitic)} parasitic/polyglot payload(s) attached to {kind} (e.g. {parasitic[0]['payload_type']} at offset {parasitic[0]['offset']}).",
            ))

    decoded = deobfuscate_payloads(data)
    if decoded:
        r["Decoded payloads"] = decoded
        findings.append(make_finding(
            "medium",
            "Encoded/obfuscated payload decoded",
            f"Safely decoded {len(decoded)} Base64 or hex-escaped payload(s) for review.",
        ))

    xor_pe = detect_xor_pe(data)
    if xor_pe:
        r["XOR-encoded PE"] = xor_pe
        findings.append(make_finding(
            "high",
            "XOR-encoded PE stub detected",
            f"Found single-byte XOR-encoded DOS stub (key {xor_pe['key']}) at offset {xor_pe['offset']}.",
        ))

    if isolate:
        dec_r, dec_findings = run_isolated_decode(data, kind)
        r.update(dec_r)
        findings.extend(dec_findings)
    else:
        try:
            details(data, kind, r, findings)
        except ImportError as exc:
            findings.append(make_finding("low", "Optional decoder unavailable", f"Optional decoder unavailable: {exc}."))
        except Exception as exc:
            findings.append(make_finding("low", "Partial decoding", f"Partial decoding: {str(exc)[:300]}"))
        if data.startswith((b"\xff\xd8", b"\x89PNG", b"GIF8", b"BM", b"P6", b"P3", b"II*", b"MM\x00*")) or data[8:12] == b"WEBP":
            try:
                try:
                    from ..imaging import photo
                except ImportError:
                    from src.filedna.imaging import photo
                r.update(photo.describe(data))
            except Exception as exc:
                findings.append(make_finding("low", "Photo tools unavailable", f"Photo tools unavailable: {str(exc)[:150]}"))
            try:
                from PIL import Image as _Im
                from pyzbar.pyzbar import decode as _qr_decode  # type: ignore
                qrs = _qr_decode(_Im.open(io.BytesIO(data)))
                if qrs:
                    r["QR / Barcodes"] = [{"type": q.type, "data": q.data.decode("utf-8", "replace")[:512]} for q in qrs]
            except ImportError:
                pass
            except Exception:
                pass

    r["Summary"] = build_summary(findings)

    strings = []
    for pattern, encoding in [(rb"[ -~]{5,}", "ascii"), (rb"(?:[ -~]\x00){5,}", "utf-16-le")]:
        for index, m in enumerate(re.finditer(pattern, data)):
            if index == 1500:
                findings.append(make_finding(
                    "low",
                    f"{encoding} strings truncated",
                    f"{encoding} string preview was limited to 1,500 results.",
                ))
                break
            strings.append([m.start(), encoding, data[m.start():min(m.end(), m.start() + 512)].decode(encoding, "replace")])
    for seg in carvable:
        strings.append([seg["offset"], "marker", f"--- {seg['reason']} ---"])
    strings.append([len(data), "marker", "--- End of File ---"])
    r["Strings"] = sorted(strings)
    r["Byte frequencies"] = {"%02X" % k: counts[k] for k in range(256)}
    r["Entropy profile"] = entropy_profile(data)
    tl = build_timeline(r)
    if tl:
        r["Timeline"] = tl
    if av_scan:
        try:
            try:
                from ..services import av_scanner
            except ImportError:
                from src.filedna.services import av_scanner
            av_res = av_scanner.scan_all(data)
            r["Antivirus"] = av_res
            if av_res.get("infected"):
                findings.append(make_finding(
                    "high",
                    "Local antivirus threat detected",
                    "One or more local antivirus engines flagged this file as a threat.",
                ))
        except Exception as exc:
            r["Antivirus"] = {"error": str(exc)[:200]}
    mitre = map_mitre_attack(findings, data)
    if mitre:
        r["MITRE ATT&CK"] = mitre
    if "Image" in r:
        r["Metadata summary"] = summarize_metadata(r, kind)

    # Dedicated AI & Provenance Details (available indicators only; never proof of origin)
    exif_str = json.dumps(r.get("EXIF", {}), default=str).lower()
    c2pa_str = json.dumps(c2pa, default=str).lower() if c2pa else ""
    ai_keywords = (
        "ai_generated", "trainedalgorithmicmedia", "compositewithtrainedalgorithmicmedia",
        "claude", "anthropic", "openai", "dall-e", "midjourney",
        "stable diffusion", "comfyui", "automatic1111", "firefly",
        "gemini", "imagen", "flux", "sora", "runway",
    )
    ai_matches = sorted({
        k for k in ai_keywords
        if k in c2pa_str or k in exif_str or (len(data) <= 4 * 1024 * 1024 and k.encode("ascii") in data.lower())
    })
    r["AI details"] = {
        "status": "Indicators detected" if (ai_matches or c2pa) else "No AI-origin metadata detected",
        "confidence": "Observed" if (ai_matches or c2pa) else "Inconclusive",
        "c2pa_present": bool(c2pa),
        "c2pa_signature_verified": False,
        "indicators": ai_matches,
        "note": (
            "Available provenance indicators extracted from file metadata or C2PA markers; cryptographic verification was not performed."
            if (ai_matches or c2pa)
            else "No AI-origin or C2PA metadata found. Absence of metadata does not confirm human creation."
        ),
    }

    r["Summary"] = build_summary(findings)
    return r


def summarize_metadata(report, kind):
    """Expert-system summary of key image metadata clues (camera, software, GPS, stripped EXIF)."""
    clues = []
    exif = report.get("EXIF", {})
    img = report.get("Image", {})
    info = img.get("metadata", {})
    make = exif.get("Make", "")
    model = exif.get("Model", "")
    if make or model:
        clues.append(f"Camera: {(make + ' ' + model).strip()}")
    sw = exif.get("Software") or info.get("Software") or info.get("software")
    if sw:
        clues.append(f"Software footprint: {sw}")
    if "GPS" in report and report["GPS"]:
        clues.append(report["GPS"].get("Status", "GPS location tags are present."))
    if kind == "JPEG image" and not exif:
        clues.append("EXIF metadata is absent (stripped or re-encoded).")
    c2pa = report.get("Content Credentials (C2PA)", {})
    c2pa_text = json.dumps(c2pa).lower() if c2pa else ""
    ai_hits = [k for k in ("ai_generated", "trainedalgorithmicmedia", "claude", "anthropic", "openai", "dall-e", "midjourney", "stable diffusion", "firefly", "gemini", "imagen") if k in c2pa_text or (sw and k in str(sw).lower())]
    if ai_hits:
        clues.append(f"AI label: AI-related metadata detected ({', '.join(ai_hits)}).")
    if not clues:
        clues.append("No camera, software, or GPS metadata found.")
    return clues


def _stix_string_literal(value):
    """Return a STIX pattern string body, or None for characters it cannot represent."""
    value = str(value)
    if any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        return None
    return value.replace("\\", "\\\\").replace("'", "\\'")


def export_stix_bundle(report):
    """Export file hash and extracted IOCs as a STIX 2.1 JSON bundle."""
    import uuid
    objs = []
    ov = report.get("Overview", {})
    sha256 = report.get("Hashes", {}).get("sha256")
    sha256_literal = _stix_string_literal(sha256) if sha256 else None
    if sha256_literal is not None:
        objs.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "name": f"File: {ov.get('filename', 'unknown')}",
            "pattern": f"[file:hashes.'SHA-256' = '{sha256_literal}']",
            "pattern_type": "stix",
        })
    iocs = report.get("Indicators", {})
    for url in iocs.get("urls", [])[:25]:
        url_literal = _stix_string_literal(url)
        if url_literal is None:
            continue
        objs.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "pattern": f"[url:value = '{url_literal}']",
            "pattern_type": "stix",
        })
    for ip in iocs.get("ipv4", [])[:25]:
        ip_literal = _stix_string_literal(ip)
        if ip_literal is None:
            continue
        objs.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "pattern": f"[ipv4-addr:value = '{ip_literal}']",
            "pattern_type": "stix",
        })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}


def build_timeline(report):
    """Aggregate timestamps from PE, EXIF, PDF, and ZIP metadata into a chronological list."""
    events = []
    pe = report.get("PE header", {})
    if pe.get("compile_time"):
        events.append({"timestamp": pe["compile_time"], "source": "PE compile_time"})
    exif = report.get("EXIF", {})
    for k in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
        if k in exif:
            events.append({"timestamp": str(exif[k]), "source": f"EXIF {k}"})
    pdf_meta = report.get("PDF", {}).get("metadata", {})
    for k in ("/CreationDate", "/ModDate"):
        if k in pdf_meta:
            events.append({"timestamp": str(pdf_meta[k]), "source": f"PDF {k}"})
    for entry in report.get("Archive inventory", [])[:50]:
        dt = entry.get("modified")
        if isinstance(dt, (list, tuple)) and len(dt) == 6:
            events.append({
                "timestamp": f"{dt[0]:04d}-{dt[1]:02d}-{dt[2]:02d}T{dt[3]:02d}:{dt[4]:02d}:{dt[5]:02d}",
                "source": f"ZIP {entry.get('name', '')[:60]}",
            })
    return sorted(events, key=lambda e: e["timestamp"])


def append_custody_log(report, log_path=None):
    """Append an immutable-style JSONL chain-of-custody record for the analyzed file."""
    target = Path(log_path) if log_path else Path(__file__).with_name("filedna_custody.jsonl")
    ov = report.get("Overview", {})
    sm = report.get("Summary", {})
    entry = {
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "filename": ov.get("filename"),
        "bytes": ov.get("bytes"),
        "sha256": report.get("Hashes", {}).get("sha256"),
        "overall_risk": sm.get("overall_risk"),
        "findings": sm.get("total", 0),
    }
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return str(target)


def compare_files(data_a, name_a, data_b, name_b):
    """Compare two files side by side, reporting byte differences and metadata/findings differences."""
    rep_a = inspect(data_a, name_a)
    rep_b = inspect(data_b, name_b)

    min_len = min(len(data_a), len(data_b))
    max_len = max(len(data_a), len(data_b))
    diff_offsets = []
    for idx in range(min_len):
        if data_a[idx] != data_b[idx]:
            diff_offsets.append({
                "offset": idx,
                "a": f"{data_a[idx]:02x}",
                "b": f"{data_b[idx]:02x}",
            })
            if len(diff_offsets) >= 64:
                break

    total_diff_bytes = sum(1 for i in range(min_len) if data_a[i] != data_b[i]) + (max_len - min_len)

    ov_a = rep_a["Overview"]
    ov_b = rep_b["Overview"]
    meta_diffs = []
    for key in ("detected", "bytes", "entropy", "distinct_bytes"):
        if ov_a.get(key) != ov_b.get(key):
            meta_diffs.append({"section": "Overview", "field": key, "a": ov_a.get(key), "b": ov_b.get(key), "status": "changed"})
    if rep_a["Hashes"]["sha256"] != rep_b["Hashes"]["sha256"]:
        meta_diffs.append({"section": "Hashes", "field": "sha256", "a": rep_a["Hashes"]["sha256"], "b": rep_b["Hashes"]["sha256"], "status": "changed"})

    for section in ("EXIF", "PDF", "PE", "Office", "Image metadata", "Photo metadata", "Format details"):
        sa = rep_a.get(section)
        sb = rep_b.get(section)
        if not isinstance(sa, dict) and not isinstance(sb, dict):
            continue
        da = sa if isinstance(sa, dict) else {}
        db = sb if isinstance(sb, dict) else {}
        for k in sorted(set(da.keys()) | set(db.keys())):
            in_a, in_b = k in da, k in db
            va = da.get(k)
            vb = db.get(k)
            if in_a and not in_b:
                meta_diffs.append({"section": section, "field": k, "a": va, "b": None, "status": "removed"})
            elif in_b and not in_a:
                meta_diffs.append({"section": section, "field": k, "a": None, "b": vb, "status": "added"})
            elif va != vb:
                meta_diffs.append({"section": section, "field": k, "a": va, "b": vb, "status": "changed"})

    titles_a = {f["title"] for f in rep_a["Observations"]}
    titles_b = {f["title"] for f in rep_b["Observations"]}

    return {
        "file_a": {"name": name_a, "overview": ov_a, "summary": rep_a["Summary"]},
        "file_b": {"name": name_b, "overview": ov_b, "summary": rep_b["Summary"]},
        "byte_diff": {
            "identical": total_diff_bytes == 0,
            "total_differing_bytes": total_diff_bytes,
            "size_delta": len(data_b) - len(data_a),
            "fuzzy_similarity": fuzzy_similarity(rep_a["Hashes"].get("fuzzy", ""), rep_b["Hashes"].get("fuzzy", "")),
            "first_differences": diff_offsets,
        },
        "metadata_diff": meta_diffs,
        "findings_only_in_a": sorted(titles_a - titles_b),
        "findings_only_in_b": sorted(titles_b - titles_a),
    }


def export_html_report(report):
    """Render a printable standalone HTML report from an inspection report dict."""
    ov = report.get("Overview", {})
    summary = report.get("Summary", {})
    counts = summary.get("counts", {})
    esc = html.escape

    rows = []
    for f in report.get("Observations", []):
        sev = esc(str(f.get("severity", "low")))
        title = esc(str(f.get("title", "")))
        reason = esc(str(f.get("reason", "")))
        rows.append(f'<tr><td><span class="sev {sev}">{sev.upper()}</span></td><td><strong>{title}</strong></td><td>{reason}</td></tr>')

    hash_rows = "".join(
        f"<tr><th>{esc(k)}</th><td><code>{esc(str(v))}</code></td></tr>"
        for k, v in report.get("Hashes", {}).items()
    )

    case_info = report.get("Case notes", {})
    case_html = ""
    if any(case_info.values()):
        case_html = f"<p><strong>Case ID:</strong> {esc(str(case_info.get('case_id', '')))} &bull; <strong>Tags:</strong> {esc(str(case_info.get('tags', '')))}<br><strong>Analyst Notes:</strong> {esc(str(case_info.get('notes', '')))}</p>"
    meta_sum = report.get("Metadata summary", [])
    meta_html = ("<h2>Metadata Summary</h2><ul>" + "".join(f"<li>{esc(str(c))}</li>" for c in meta_sum) + "</ul>") if meta_sum else ""
    ai_info = report.get("AI details", {})
    ai_html = ""
    if ai_info:
        ai_inds = ", ".join(esc(str(x)) for x in ai_info.get("indicators", [])) or "None"
        ai_html = (
            "<h2>AI &amp; Provenance Details</h2>"
            f"<p><strong>Status:</strong> {esc(str(ai_info.get('status', 'Unknown')))} "
            f"({esc(str(ai_info.get('confidence', 'Inconclusive')))}) &bull; "
            f"<strong>C2PA Present:</strong> {esc('Yes' if ai_info.get('c2pa_present') else 'No')} &bull; "
            f"<strong>Indicators:</strong> {ai_inds}<br>"
            f"<em>{esc(str(ai_info.get('note', '')))}</em></p>"
        )

    try:
        from .. import __version__ as filedna_version
    except ImportError:
        filedna_version = "1.0.1"

    cov = report.get("Coverage", {})
    cov_status = esc(str(cov.get("status", "Complete")))
    cov_notes = cov.get("unavailable", [])
    cov_html = (
        f"<h2>Analysis Coverage: {cov_status}</h2>"
        + ("<ul>" + "".join(f"<li>{esc(str(n))}</li>" for n in cov_notes) + "</ul>" if cov_notes else "<p>All configured analyzers completed.</p>")
    )
    gen_utc = esc(str(ov.get("generated_utc", "")))
    ver_str = esc(str(ov.get("filedna_version", filedna_version)))

    confidence_html = (
        "<h2>Analysis Confidence System</h2>"
        "<p>Heuristic findings are pattern-based indicators for review, not definitive proof.</p>"
        "<ul>"
        "<li><strong>Verified</strong> — Directly calculated or successfully validated.</li>"
        "<li><strong>Observed</strong> — Information extracted from file contents.</li>"
        "<li><strong>Heuristic</strong> — Pattern-based interpretation.</li>"
        "<li><strong>Inconclusive</strong> — Insufficient evidence.</li>"
        "<li><strong>Unavailable</strong> — Required capability or dependency missing.</li>"
        "</ul>"
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>FileDNA Report - {esc(str(ov.get('filename', 'file')))}</title>
<style>
body{{font-family:Inter,system-ui,-apple-system,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;background:#fff;color:#0f172a;line-height:1.5;color-scheme:light}}
h1,h2{{margin:16px 0 8px;color:#0f172a}}
table{{width:100%;border-collapse:collapse;margin:12px 0}}
th,td{{border:1px solid #e2e8f0;padding:8px;text-align:left;font-size:13.5px}}
th{{background:#f8fafc;color:#0f172a}}
.sev{{padding:2px 8px;border-radius:4px;font-weight:700;font-size:11px;color:#fff}}
.high{{background:#b91c1c}}.medium{{background:#b45309}}.low{{background:#0369a1}}
code{{word-break:break-all;font-family:"JetBrains Mono",ui-monospace,Consolas,monospace;font-size:12px}}
@media print{{body{{margin:0}}}}
</style></head><body>
<h1>FileDNA Inspection Report <small style="font-size:13px;font-weight:500;color:#475569">v{ver_str}</small></h1>
{f'<p style="color:#475569;font-size:12.5px"><strong>Generated (UTC):</strong> {gen_utc}</p>' if gen_utc else ''}
{case_html}
<p><strong>File:</strong> {esc(str(ov.get('filename', '')))} &bull;
<strong>Detected file format:</strong> {esc(str(ov.get('detected', '')))} &bull;
<strong>Size:</strong> {ov.get('bytes', 0):,} bytes &bull;
<strong>Statistical entropy:</strong> {ov.get('entropy', 0)}</p>
<h2>Summary (Heuristic Risk Assessment: {esc(str(summary.get('overall_risk', 'none')).upper())})</h2>
<p>High: {counts.get('high', 0)} &bull; Medium: {counts.get('medium', 0)} &bull; Low: {counts.get('low', 0)}</p>
{cov_html}
<table><thead><tr><th>Severity</th><th>Finding</th><th>Explanation</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="3">No findings reported.</td></tr>'}</tbody></table>
{meta_html}
{ai_html}
<h2>Calculated File Digests (Verified)</h2>
<table><tbody>{hash_rows}</tbody></table>
{confidence_html}
</body></html>"""
