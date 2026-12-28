<div align="center">

# FileDNA — Every File Has a Story

**An open-source digital forensic workbench for inspecting, understanding and verifying digital files.**

*Built for cybersecurity students, researchers, journalists, photographers, and digital forensic professionals.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)

[GitHub Repository](https://github.com/thegitguru/filedna) &bull; [Vercel Config](vercel.json)

*Inspect file structure, metadata, readable strings, raw bytes, archives, executables, and image forensics locally or via Vercel — without executing untrusted files.*

</div>

---

## Key Capabilities

| Category | Capabilities |
| :--- | :--- |
| **File & Archive Security** | Magic-byte identification (`PE`, `ELF`, `Mach-O`, `LNK`, `ICO`, `PNG`, `JPEG`, `BMP`, `TIFF`, `GIF`, `PPM`, `WebM/MKV`, `MP4`, `PDF`, `SQLite`, `EVTX`, `Registry`, `PCAP`), parasitic/polyglot attachment detection, path traversal, zip bombs, ZIP CRC validation, encrypted entries, executables in archives, double extensions, XOR-encoded PE stubs, secret/credential scanner |
| **Image & Media Forensics** | Error Level Analysis (`ELA`), Noise Residual, Luminance Gradient, Clone / Copy-Move, Bit-Plane (`LSB`), JPEG Ghost (`Q75`), Stereogram Decoder, RGB Histogram Analysis, Hidden Pixels, Color Adjustment, Edge Detection, Channel views, `ICC+` side-by-side strip, EXIF/GPS & thumbnail mismatch check, Metadata Summary & AI-origin label, C2PA Content Credentials, QR/Barcode decoder, Audio `.wav` LSB check, MP4/MOV `ftyp`/`mvhd`, ICO Favicon MurmurHash3 |
| **Documents & Binaries** | Office `.rels` external links & remote templates, VBA macro detection, SVG active-script scanner, resilient PDF metadata/text and embedded-file inspection with malformed/encrypted handling, PDF `/JavaScript` & `/EmbeddedFiles`, PE imports, packers/compilers (`UPX`, `.NET`, `Go`, `Rust`, `PyInstaller`), per-section entropy & Authenticode signature presence, PEM certificate viewer, RFC 5322 `.eml` header detection, headers & attachment inventory, SQLite table browser |
| **Threat Intel & DFIR** | YARA rules (`yara-python` preferred; explicit limited fallback for string groups, basic literals/hex patterns, and file-size comparisons; unsupported rules are reported, not approximated), live regex tester, deterministic 64-window entropy profile, MITRE ATT&CK technique mapping, STIX 2.1 IOC export, printable executive HTML & JSON reports, side-by-side file diff, folder triage, optional local AV (`Windows Defender` / `ClamAV`) |

---

## Quick Start

### 1. Clone & Install
**Supported Python versions:** `3.10`, `3.11`, `3.12`, `3.13`

```bash
git clone https://github.com/thegitguru/filedna.git
cd filedna

# Reproducible pinned install (tested lockfile)
pip install -r requirements-lock.txt

# Or modular install via pyproject.toml
pip install -e .                  # Core only (Pillow, pypdf)
pip install -e ".[forensics]"     # Core + extended forensic analyzers
pip install -e ".[forensics,dev]" # + desktop packaging tools
```

### 2. Launch Web Dashboard
```bash
python filedna.py
```

### 3. Deploy to Vercel
```bash
vercel
```

### 4. Build Windows Desktop Executable
```bash
pip install pyinstaller
pyinstaller --onefile --add-data "src/filedna;src/filedna" --add-data "rules;rules" filedna.py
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

The local dashboard limits folder scans to the current user's home directory by default. Scans skip symlinks and are bounded by depth, file count, per-file size, and aggregate size limits. To allow additional scan roots, set `FILEDNA_SCAN_ROOTS` to absolute paths separated by the platform path separator before starting FileDNA (for example, on Windows: `$env:FILEDNA_SCAN_ROOTS = "C:\Cases;D:\Evidence"`). Custom YARA rules are stored only under the project `rules/` directory, limited to 1 MiB, and syntax-checked before saving.

---

<details>
<summary><strong>Project Structure</strong></summary>

```text
├── api/index.py          # Vercel Python serverless entrypoint
├── src/filedna/
│   ├── core/http_common.py       # Shared HTTP validation, URL fetch, capabilities & scan-root policy
│   ├── analyzers/checks.py       # Signatures, security checks, parasitic detection, C2PA, YARA, MITRE, XOR-PE, blocklist
│   ├── decoders/                 # Format decoders, subprocess isolation, metadata summary, compare, HTML/STIX export
│   ├── imaging/photo.py          # Image forensics (ELA, noise, clone, bitplane, ghost, stereogram, histogram, ICC)
│   ├── services/server.py        # Local HTTP server & API endpoints
│   ├── services/av_scanner.py    # Optional local Defender / ClamAV scanner
│   ├── web/                      # Modular CSS, JS, Web Workers, and locales
│   ├── dashboard.html            # Forensic dark/light-mode web UI shell
│   ├── manifest.json             # PWA manifest
│   └── sw.js                     # Offline service worker
├── rules/starter.yar     # Starter YARA rules
├── filedna.py            # CLI entrypoint
├── requirements.txt      # Core & optional forensic dependencies
├── vercel.json           # Vercel routing config
└── LICENSE               # MIT License
```

</details>

---

## Documentation

- [Architecture & Performance Targets](docs/ARCHITECTURE.md)
- [HTTP API Reference](docs/API.md)

---

## File Retention & Processing

- **Stateless processing**: Uploaded files are analyzed in memory and are not stored or logged on the server.
- **Deployment limits**: Local mode supports uploads up to **64 MiB**; hosted Vercel deployments enforce a **4 MiB** request limit.
- **In-browser processing**: Compatible image views (channel masks, bit-planes, edges, adjustments, histograms) and chunked hex/regex searches run locally in your browser.

---

## Acceptable Use Policy

FileDNA permits all file types for legitimate forensic, security, and research analysis **with the strict exception of child pornography (CSAM) and child erotica**, both of which are illegal under Federal law and strictly prohibited. Operators may place a local `blocklist_sha256.txt` file in `rules/` to flag known prohibited SHA-256 hashes.

---

## License

Copyright © 2026 [Aryan Verma](https://github.com/thegitguru).  
Released under the [MIT License](LICENSE).
