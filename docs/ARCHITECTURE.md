# FileDNA Architecture

## Directory Layout
- `api/` — Vercel serverless HTTP entrypoint (`index.py`).
- `src/filedna/core/` — Shared HTTP validation, SSRF-safe URL fetch, capabilities, and scan-root policies (`http_common.py`).
- `src/filedna/analyzers/` — Static file checks, entropy, hashing, YARA, MITRE ATT&CK, and indicator extraction (`checks.py`).
- `src/filedna/decoders/` — Format-specific decoders, `compare_files()`, and HTML report generation (`legacy.py`).
- `src/filedna/imaging/` — Image forensics (`photo.py`).
- `src/filedna/services/` — Local HTTP server (`server.py`) and optional AV integration (`av_scanner.py`).
- `src/filedna/web/` — Modular frontend assets (`css/styles.css`, `js/app.js`, `workers/search.worker.js`, `workers/entropy.worker.js`, `locales/{en,es,fr}.json`).
- `tests/` — Automated unit and integration tests.
- `docs/` — Architecture ([ARCHITECTURE.md](ARCHITECTURE.md)) and API reference ([API.md](API.md)).
- `examples/` — Sample artifacts for testing and demonstration.

## Web Workers & WebAssembly Extension Point
- `search.worker.js`: Chunked 1 MiB hex byte-pattern and `latin1` regex search off the main UI thread.
- `entropy.worker.js`: Chunked 1 MiB Shannon entropy and magic-byte header detection off the main UI thread; checks `typeof WebAssembly === "object"` as the drop-in point for compiled `.wasm` acceleration kernels.

## Proposed Performance & Quality Targets

*Note: The following are proposed engineering targets, not measured benchmark results.*

| Metric | Target |
|---|---:|
| First meaningful display | Under 2 seconds |
| Small-file inspection | Under 2 seconds |
| 4 MiB file inspection | Under 5 seconds |
| Interface interaction feedback | Under 100 ms |
| Lighthouse accessibility | 95+ |
| Lighthouse performance | 90+ |
