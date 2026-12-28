# Changelog

All notable changes to FileDNA are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-28

### Added
- Modular package layout under `src/filedna/` (`core/`, `analyzers/`, `decoders/`, `imaging/`, `services/`, `web/`).
- Single authoritative version (`__version__ = "1.0.0"`) shared across `pyproject.toml`, CLI (`--version`), `capabilities()`, dashboard, and exported HTML reports.
- `pyproject.toml` with optional extras (`forensics`, `barcode`, `dev`, `all`) and pinned `requirements-lock.txt`.
- Streaming FIPS 180-4 SHA-256 hasher (`Sha256Stream`) for constant-memory chunk-based batch hashing, separate hashing/analysis progress bars, and batch cancellation.
- Sortable batch results table with copyable full SHA-256, per-file **Inspect**, and CSV/JSON export.
- Size-grouped + partial-hash + full-SHA-256 duplicate detection.
- MD5/SHA-1/SHA-256 checksum verifier and `.sha256` manifest loading.
- Interactive before-and-after image comparison slider with synchronized zoom.
- In-browser metadata removal preview panel.
- Evidence Timeline, collapsible File Structure Tree with offset jump buttons, and opt-in EXIF GPS coordinate card.
- Opt-in `localStorage` case note persistence with JSON export/import and **Clear Saved Data**.
- 5-tier **Analysis Confidence System** documented in `docs/FORENSIC_INTERPRETATION.md` and embedded in exported HTML reports.
- PWA manifest, offline service worker (`filedna-v4`), and chunked Web Workers (`search.worker.js`, `entropy.worker.js`).
- Expanded test suite (18 tests) and cross-platform GitHub Actions CI (Ubuntu, Windows, macOS, Python 3.11–3.13 + 3.14 experimental).
- Developer API reference (`docs/API.md`), architecture documentation (`docs/ARCHITECTURE.md`), and community adoption files.

### Fixed
- Vercel rewrite path forwarding (`?__path=/$1`) so `/web/*`, `/manifest.json`, and `/api/rules` return proper MIME types and JSON responses.
- CSP header rules (`'self'` for scripts/styles, `manifest-src 'self'`, `worker-src 'self' blob:`).
- Local `server.py` asset paths for `manifest.json`, `sw.js`, and `rules/`.
- Deployment-specific upload limits (`4 MiB` on Vercel, `64 MiB` locally).
- Restricted folder scanning and custom YARA rule editing to local mode with explicit `403` JSON responses on Vercel.
