<div align="center">

# FileDNA

**Open-Source Static File Forensics, Malware Triage & Image Analysis Workbench**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Vercel Ready](https://img.shields.io/badge/Deploy-Vercel-000000?logo=vercel)](vercel.json)
[![GitHub](https://img.shields.io/badge/GitHub-thegitguru%2Ffiledna-181717?logo=github)](https://github.com/thegitguru/filedna)

*Inspect file structure, metadata, readable strings, raw bytes, archives, executables, and image forensics locally or via Vercel — without executing untrusted files.*

</div>

---

## Key Capabilities

| Category | Capabilities |
| :--- | :--- |
| **File & Archive Security** | Magic-byte identification (`PE`, `ELF`, `Mach-O`, `PNG`, `JPEG`, `BMP`, `TIFF`, `GIF`, `PPM`, `WebM/MKV`, `MP4`, `PDF`, `SQLite`, `EVTX`, `Registry`, `PCAP`), parasitic/polyglot attachment detection, path traversal, zip bombs, encrypted entries, executables in archives, double extensions, XOR-encoded PE stubs |
| **Image & Media Forensics** | Error Level Analysis (`ELA`), Noise Residual, Luminance Gradient, Clone / Copy-Move, Bit-Plane (`LSB`), JPEG Ghost (`Q75`), Stereogram Decoder, RGB Histogram Analysis, Hidden Pixels, Color Adjustment, Edge Detection, Channel views, `ICC+` side-by-side strip, EXIF/GPS & thumbnail mismatch check, Metadata Summary & AI-origin label, C2PA Content Credentials, MP4/MOV `ftyp`/`mvhd` |
| **Documents & Binaries** | Office `.rels` external links & remote templates, VBA macro detection, PDF `/JavaScript` & `/EmbeddedFiles`, PE imports, per-section entropy & Authenticode signature presence, `.eml` headers & attachments, SQLite table browser |
| **Threat Intel & DFIR** | YARA rules (`yara-python` + built-in fallback), MITRE ATT&CK technique mapping, STIX 2.1 IOC export, printable executive HTML & JSON reports, side-by-side file diff, folder triage, optional local AV (`Windows Defender` / `ClamAV`) |

---

## Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/thegitguru/filedna.git
cd filedna
pip install -r requirements.txt
```

### 2. Launch Web Dashboard
```bash
python filedna.py
```

### 3. Deploy to Vercel
```bash
vercel
```

---

## CLI Reference

```bash
# Analyze a single file (optional JSON, HTML report, YARA rules, or local AV)
python filedna.py analyze <file> [--json] [--html report.html] [--rules rules/] [--av]

# Scan a folder (use --triage to show only High/Medium risk files)
python filedna.py scan <folder> [--triage] [--json] [--rules rules/]

# Render a forensic photo view
python filedna.py photo <image> --mode <ela|noise|clone|bitplane|ghost|stereogram|histogram> -o out.png

# Compare two files side by side
python filedna.py compare <file_a> <file_b> [--json]

# Baseline & integrity verification
python filedna.py baseline <folder> -o baseline.json
python filedna.py verify <folder> baseline.json

# Download starter community YARA rules
python filedna.py update-rules
```

---

<details>
<summary><strong>Project Structure</strong></summary>

```text
├── api/index.py          # Vercel Python serverless entrypoint
├── src/filedna/
│   ├── checks.py         # Signatures, security checks, parasitic detection, C2PA, YARA, MITRE, XOR-PE, blocklist
│   ├── decoders.py       # Format decoders, subprocess isolation, metadata summary, compare, HTML/STIX export
│   ├── server.py         # Local HTTP server & API endpoints
│   ├── av_scanner.py     # Optional local Defender / ClamAV scanner
│   ├── photo.py          # Image forensics (ELA, noise, clone, bitplane, ghost, stereogram, histogram, ICC)
│   └── dashboard.html    # Forensic dark-mode web UI
├── rules/starter.yar     # Starter YARA rules
├── filedna.py            # CLI entrypoint
├── requirements.txt      # Core & optional forensic dependencies
├── vercel.json           # Vercel routing config
└── LICENSE               # MIT License
```

</details>

---

## Acceptable Use Policy

FileDNA permits all file types for legitimate forensic, security, and research analysis **with the strict exception of child pornography (CSAM) and child erotica**, both of which are illegal under Federal law and strictly prohibited. Operators may place a local `blocklist_sha256.txt` file in `rules/` to flag known prohibited SHA-256 hashes.

---

## License

Copyright © 2026 [Aryan Verma](https://github.com/thegitguru).  
Released under the [MIT License](LICENSE).
