# FileDNA

**Static File Forensics, Malware Triage & Image Analysis Workbench**

FileDNA inspects file structure, metadata, readable strings, raw bytes, archives, executables, and image forensics locally or via Vercel—without executing untrusted files.

---

## Key Capabilities

| Category | Features |
| :--- | :--- |
| **File & Archive Security** | Magic-byte identification (PE, ELF, Mach-O, PNG, JPEG, BMP, TIFF, WebM/MKV, MP4, PDF, SQLite, EVTX, Registry, PCAP), path traversal, zip bombs, encrypted entries, executables in archives, double extensions, XOR-encoded PE stubs |
| **Image & Media Forensics** | Error Level Analysis (ELA), Hidden Pixels, Color Adjustment, Edge Detection, Channel views, ICC+ side-by-side strip, JPEG quantization matrix, EXIF/GPS, C2PA Content Credentials, MP4/MOV `ftyp`/`mvhd` |
| **Documents & Binaries** | Office `.rels` external links & remote templates, VBA macro detection, PDF `/JavaScript` & `/EmbeddedFiles`, PE imports & per-section entropy & Authenticode signature presence, `.eml` headers & attachments, SQLite table browser |
| **Threat Intel & DFIR** | YARA rules (`yara-python` + built-in fallback), MITRE ATT&CK technique mapping, STIX 2.1 IOC export, printable HTML & JSON reports, side-by-side file diff, folder triage, optional local AV (`Windows Defender` / `ClamAV`) |

---

## Project Structure

```text
├── api/index.py          # Vercel Python serverless entrypoint
├── src/filedna/
│   ├── checks.py         # Signatures, security checks, C2PA, YARA, MITRE, XOR-PE
│   ├── decoders.py       # Format decoders, subprocess isolation, compare, HTML/STIX export
│   ├── server.py         # Local HTTP server & API endpoints
│   ├── av_scanner.py     # Optional local Defender / ClamAV scanner
│   ├── photo.py          # Image forensics (ELA, hidden pixels, ICC, channels)
│   └── dashboard.html    # Forensic dark-mode web UI
├── rules/starter.yar     # Starter YARA rules
├── filedna.py            # CLI entrypoint
├── requirements.txt      # Core & optional forensic dependencies
└── vercel.json           # Vercel routing config
```

---

## Quick Start

### Web Dashboard (Local)
```bash
pip install -r requirements.txt
python filedna.py
```

### Deploy to Vercel
```bash
vercel
```

### CLI Usage
```bash
python filedna.py analyze <file> [--json] [--html report.html] [--rules rules/] [--av]
python filedna.py scan <folder> [--triage] [--json] [--rules rules/]
python filedna.py compare <file_a> <file_b> [--json]
python filedna.py baseline <folder> -o baseline.json
python filedna.py verify <folder> baseline.json
python filedna.py update-rules
```

---

## Acceptable Use Policy

FileDNA permits all file types for legitimate forensic, security, and research analysis **with the strict exception of child pornography (CSAM) and child erotica**, both of which are illegal under Federal law and strictly prohibited. Operators may place a local `blocklist_sha256.txt` file in `rules/` to flag known prohibited SHA-256 hashes.
