<div align="center">

# FileDNA — Every File Has a Story

**An open-source digital forensic workbench for inspecting, understanding, and verifying digital files.**

*Built for cybersecurity students, researchers, journalists, photographers, and digital forensic professionals.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10–3.13](https://img.shields.io/badge/Python-3.10%E2%80%933.13-3776AB.svg)](pyproject.toml)

[Live Demo](https://filedna.vercel.app) &bull; [GitHub Repository](https://github.com/thegitguru/filedna) &bull; [API Reference](docs/API.md) &bull; [Architecture](docs/ARCHITECTURE.md)

</div>

---

## 1. Project Overview

FileDNA performs static file forensics, malware triage, and image analysis locally via CLI/web server or as a hosted Vercel deployment—**without executing untrusted files**. It combines magic-byte identification, cryptographic hashing, entropy analysis, format decoders, YARA rules, and browser-side image forensics in a single workbench.

## 2. Live Demonstration

Try the hosted cloud workbench at **[https://filedna.vercel.app](https://filedna.vercel.app)** (4 MiB request limit, read-only rules). Click **Try Sample File** on the homepage to inspect a synthetic artifact without uploading your own file.

## 3. Screenshots

![FileDNA Light-Mode Homepage](docs/screenshots/home-light-1280.png)

![FileDNA Light-Mode Analysis Report](docs/screenshots/report-light-1280.png)

![FileDNA Mobile Layout](docs/screenshots/home-mobile-390.png)

## 4. Quick Installation

**Supported Python versions:** `3.10`, `3.11`, `3.12`, `3.13` (`3.14` tested as experimental in CI).

```bash
git clone https://github.com/thegitguru/filedna.git
cd filedna

# Option A: Reproducible pinned install (tested lockfile)
pip install -r requirements-lock.txt

# Option B: Modular install via pyproject.toml
pip install -e .                  # Core only (Pillow, pypdf)
pip install -e ".[forensics]"     # Core + extended forensic analyzers
pip install -e ".[forensics,dev]" # + desktop packaging tools
```

Launch the local web dashboard:
```bash
python filedna.py
```

### Build & Run with Docker
```bash
docker build -t filedna:1.0.1 .
docker run --rm -p 8000:8000 filedna:1.0.1
```
Open `http://127.0.0.1:8000/`. Container health endpoint: `GET /health`.

### Build a Windows Desktop Executable
```bash
pip install pyinstaller
pyinstaller --onefile --add-data "src/filedna;src/filedna" --add-data "rules;rules" filedna.py
```

## 5. Supported Operating Systems

- **Windows** (`windows-latest` tested in CI; optional Windows Defender integration)
- **Linux / Ubuntu** (`ubuntu-latest` tested in CI; optional ClamAV integration)
- **macOS** (`macos-latest` tested in CI; optional ClamAV integration)

## 6. Supported File Formats

| Category | Formats |
| :--- | :--- |
| **Executables & Binaries** | `PE` (EXE/DLL), `ELF`, `Mach-O`, `LNK`, `ICO` |
| **Images & Media** | `PNG`, `JPEG`, `BMP`, `TIFF`, `GIF`, `PPM`, `WebM/MKV`, `MP4/MOV`, `WAV` |
| **Documents & Web** | `PDF`, Office Open XML (`.docx`/`.xlsx`/`.pptx`/`.rels`), `VBA` macros, `SVG`, `EML` (RFC 5322) |
| **Archives & Forensics** | `ZIP`, `SQLite`, `EVTX`, Windows Registry hives, `PCAP`, `PEM` certificates |

## 7. Local versus Cloud Comparison

- **Local (`python filedna.py`)**: Best for large files (up to **64 MiB**), private evidence, bounded folder scanning (`FILEDNA_SCAN_ROOTS`), custom YARA rule editing, and optional local AV (`Windows Defender` / `ClamAV`).
- **Cloud (`https://filedna.vercel.app`)**: Best for quick triage of small files (up to **4 MiB** due to Vercel serverless payload limits) with built-in read-only rules and zero local setup.

## 8. Feature Availability

*Matrix reflects current implementation; verify each target environment before publishing release notes.*

| Capability | Cloud | Local | Offline browser |
| :--- | :---: | :---: | :---: |
| File upload limit | 4 MiB | 64 MiB | Feature-dependent |
| Folder scanning | ❌ | ✅ | ❌ |
| Custom YARA editing | ❌ | ✅ | ❌ |
| Built-in rules | ✅ | ✅ | Cache-dependent |
| Local antivirus integration | ❌ | Optional | ❌ |
| Browser-based image processing | ✅ | ✅ | Partial |
| Byte searching | ✅ | ✅ | Loaded files |
| Full backend analysis | ✅ | ✅ | ❌ |
| Case notes | ✅ | ✅ | Browser-dependent |

## 9. Example Reports

Test report generation using the bundled sample artifact ([examples/sample_artifact.txt](examples/sample_artifact.txt)):

```bash
# Inspect and export both JSON and printable HTML reports
python filedna.py analyze examples/sample_artifact.txt --json --html sample-report.html

# Compare two files side by side
python filedna.py compare <file_a> <file_b> [--json]

# Render a forensic image view
python filedna.py photo <image> --mode <ela|noise|clone|bitplane|ghost|stereogram|histogram> -o out.png

# Folder scan, baseline, and integrity verification
python filedna.py scan <folder> [--triage] [--json] [--rules rules/]
python filedna.py baseline <folder> -o baseline.json
python filedna.py verify <folder> baseline.json
```

## 10. Accuracy and Limitations

FileDNA follows a 5-tier **Analysis Confidence System** documented in [docs/FORENSIC_INTERPRETATION.md](docs/FORENSIC_INTERPRETATION.md):

- **Verified** — Directly calculated or successfully validated (e.g., SHA-256 digests, complete-file duplicate matches).
- **Observed** — Information extracted directly from file contents (e.g., embedded EXIF metadata, detected format headers).
- **Heuristic** — Pattern-based interpretation (e.g., risk score, ELA compression inconsistency, potentially repeated image regions). **Not definitive proof.**
- **Inconclusive** — Insufficient evidence to draw a conclusion.
- **Unavailable** — Required capability or optional dependency is missing.

## 11. Privacy and Data Processing

- **Stateless backend**: Uploaded files are processed in memory and are not stored or logged on the server.
- **Browser-side processing**: Compatible image views (channels, bit-planes, edges, adjustments, histogram, metadata stripping), chunked hex/regex search, checksum verification, and incremental SHA-256 hashing run locally in the browser.
- **Optional case notes**: Case IDs, tags, and analyst notes are only saved to browser `localStorage` when **Save case notes locally in browser** is checked, with a **Clear Saved Data** button provided.
- **URL fetching**: Attempts direct browser fetch first (source sees your IP), then falls back to server-side SSRF-protected HTTPS fetch via `/api/fetch-url`.
- **Acceptable use**: All file types are permitted for legitimate forensic, security, and research use **except CSAM and child erotica**, which are strictly prohibited. Operators may place known prohibited SHA-256 hashes in `rules/blocklist_sha256.txt`.

## 12. Development Setup

```bash
git clone https://github.com/thegitguru/filedna.git
cd filedna
pip install -e ".[forensics,dev]"
```

Project layout (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/API.md](docs/API.md)):

```text
├── api/index.py                  # Vercel Python serverless entrypoint
├── src/filedna/
│   ├── __init__.py               # Single authoritative __version__
│   ├── core/http_common.py       # Shared HTTP validation, URL fetch, capabilities & scan-root policy
│   ├── analyzers/checks.py       # Signatures, security checks, parasitic detection, C2PA, YARA, MITRE, XOR-PE
│   ├── decoders/                 # Format decoders, compare_files(), HTML/STIX export
│   ├── imaging/photo.py          # Image forensics (ELA, noise, clone, bitplane, ghost, stereogram, histogram)
│   ├── services/server.py        # Local HTTP server & API endpoints
│   ├── services/av_scanner.py    # Optional local Defender / ClamAV scanner
│   ├── web/                      # Modular CSS, JS, Web Workers, and locales
│   ├── dashboard.html            # Forensic dark-mode web UI shell
│   ├── manifest.json             # PWA manifest
│   └── sw.js                     # Offline service worker (filedna-v4)
├── rules/starter.yar             # Starter YARA rules
├── tests/                        # Automated unit & integration tests
├── docs/                         # Architecture, API, and forensic interpretation docs
├── examples/sample_artifact.txt  # Bundled demo artifact
├── filedna.py                    # CLI entrypoint
├── pyproject.toml                # Package metadata & optional extras
├── requirements-lock.txt         # Pinned tested dependency lockfile
└── vercel.json                   # Vercel rewrite config
```

## 13. Running Tests

```bash
# Python unit & integration tests (37 tests)
python -m unittest discover -s tests -v

# Syntax checks
python -m py_compile filedna.py api/index.py src/filedna/services/server.py src/filedna/core/http_common.py
node --check src/filedna/web/js/app.js
node --check src/filedna/sw.js
node --check src/filedna/web/workers/search.worker.js
node --check src/filedna/web/workers/entropy.worker.js
```

Continuous Integration runs across Windows, Ubuntu, and macOS via [.github/workflows/ci.yml](.github/workflows/ci.yml).

## 14. Contribution Process

1. Fork the repository and create a feature branch.
2. Make focused, well-scoped changes aligned with the modular layout in `src/filedna/`.
3. Add or update unit tests in `tests/`.
4. Verify all checks in [Running Tests](#13-running-tests) pass locally.
5. Open a pull request describing the change and verification performed.

## 15. Troubleshooting

- **`/api/rules` returns `YARA rules unavailable` on Vercel**: Verify the rewrite in [vercel.json](vercel.json) passes `?__path=/$1` to `/api/index.py` and confirm `rules/` is deployed with the function.
- **Upload rejected as too large**: Cloud deployments enforce a **4 MiB** limit; run `python filedna.py` locally for files up to **64 MiB**.
- **Folder scan blocked**: Local scans default to your home directory. Set `FILEDNA_SCAN_ROOTS` to absolute paths separated by the platform path separator (e.g. on Windows: `$env:FILEDNA_SCAN_ROOTS = "C:\Cases;D:\Evidence"`).
- **Optional analyzer missing**: Install extended dependencies with `pip install -e ".[forensics]"`. Barcode/QR decoding (`pyzbar`) also requires native `libzbar`.

## 16. Roadmap

- Compiled WebAssembly (`.wasm`) acceleration kernels for client-side hashing and header parsing via `entropy.worker.js`.
- Expanded multi-language translations in `src/filedna/web/locales/`.
- Automated Playwright end-to-end browser tests in CI.
- Signed GitHub Releases and standalone Windows desktop installers.

## 17. Acknowledgements

FileDNA builds on the open-source Python ecosystem, including Pillow, pypdf, pefile, oletools, yara-python, c2pa-python, dpkt, pyelftools, Capstone, and the Yara-Rules community signatures.

## 18. License

Copyright © 2026 [Aryan Verma](https://github.com/thegitguru).  
Released under the [MIT License](LICENSE).
