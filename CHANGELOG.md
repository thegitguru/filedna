# Changelog

All notable changes to FileDNA are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.3] - 2026-12-29 — Camera & Image Intelligence Update

### Added
- Offline device identification database (`src/filedna/imaging/devices.py`) mapping verified model identifiers (e.g., `OnePlus LE2101` → `OnePlus 9R`) with explicit `Inferred` / `Extracted` / `Unavailable` provenance.
- Camera & Image Intelligence engine (`src/filedna/imaging/intelligence.py`) providing safe EXIF rational parsing, binary metadata decoding, photography setting formatting (ISO, aperture, shutter speed, focal length, flash, exposure program, metering mode), and image properties (megapixels, aspect ratio, orientation, compression ratio, alpha/channels).
- Smart Camera Summary card (`#cameraCard`) in the web dashboard using the permanent light-mode design system.
- Automated tests in `tests/test_camera_intelligence.py` verifying device lookup, zero-denominator/NaN/Inf handling, binary decoding, photography formatters, and strict `allow_nan=False` JSON compliance.
- Bumped service worker cache to `filedna-v10`.

## [1.0.2] - 2026-12-28 — UI Refinement, Localization & User Experience Update

### Added
- Dynamic `#toolsDrawer` grid (`cols-3` for hosted mode with 3 equal cards; `cols-4` for local mode with 4 equal cards) with responsive tablet/mobile breakpoints.
- Independent 2-column CSS masonry layout (`column-count: 2`) for `#sections.cards` so collapsing/expanding cards immediately reclaims whitespace.
- Separate **Coverage** badge (`Complete`, `Partial`, `Unavailable`, `Failed`) and accurate risk wording (`No findings detected`, `No findings detected in completed checks`, `Analysis unavailable`, `Analysis failed`).
- Human-readable Evidence Timeline labels (`Report Generated`, `File Last Modified`) preserving raw field keys in tooltips.
- Brand SVG icon, Open Graph metadata, Skip to Content link, Back to Top button, and structured footer (`Developed by Aryan Verma · Open Source · MIT License`).
- Dynamic `document.documentElement.lang` updates on language switch across all 9 languages (`56` keys each = `504` strings).
- Bumped service worker cache to `filedna-v7`.

### Changed
- Improved typography hierarchy (`clamp(28px, 4vw, 40px)` hero, `15px` body, clean sans-serif paragraphs/footer).
- Added `scroll-margin-top: 72px` so sticky headers never obscure scrolled anchors.

## [1.0.1] - 2026-12-28 — Reliability, Accuracy & Distribution Update

### Added
- Dedicated `src/filedna/cli.py` entry point (`filedna = "filedna.cli:main"`) with backward-compatible `python filedna.py` wrapper and `--host`, `--port`, `--no-browser` dashboard flags.
- `GET /health` endpoint and Docker `HEALTHCHECK` configured for port `8000` with `FILEDNA_HOST=0.0.0.0`, `FILEDNA_PORT=8000`, `FILEDNA_NO_BROWSER=1`.
- Package data declarations in `pyproject.toml` (`dashboard.html`, `manifest.json`, `sw.js`, `web/**/*`).
- Dedicated `Coverage` object (`status`, `unavailable`, `skipped_rules_count`), `filedna_version`, and UTC `generated_utc` timestamp in inspection reports and HTML exports.
- Light-mode-only scientific design system (`#FFFFFF`, `#F8FAFC`, `#0F172A`, `#2563EB`, `#E2E8F0`) with `color-scheme: light` and `prefers-reduced-motion` support.
- Automated v1.0.1 quality tests in `tests/test_v101_quality.py`, CLI tests in `tests/test_cli.py`, and mocked AV/Vercel API handler tests in `tests/test_av_and_api_handler.py` (**37/37 tests passing**, 47% total line coverage measured with `coverage 7.18.1`: `av_scanner.py` 73%, `api/index.py` 68%, `cli.py` 59%, `checks.py` 54%, `http_common.py` 45%, `server.py` 42%, `legacy.py` 38%, `photo.py` 38%).
- Docker build, startup, and `/health` verification job in `.github/workflows/ci.yml`.
- Built and verified `filedna-1.0.1-py3-none-any.whl` and `filedna-1.0.1.tar.gz` via `python -m build`.
- Updated `pyproject.toml` to SPDX `license = "MIT"` and `license-files = ["LICENSE"]` (removing deprecated license table/classifier warnings).

### Changed
- Prevented unavailable optional analyzers and skipped YARA rules from inflating file risk scores; displayed them separately in `#coverageBox` and CLI output.
- Updated `manifest.json` and `sw.js` (`filedna-v6`) for permanent light-mode-only PWA appearance.
- Synchronized single authoritative `__version__ = "1.0.1"` across package, CLI, API, dashboard, HTML reports, and `CITATION.cff`.

### Fixed
- Installed Python CLI entry point (`filedna = "filedna:main"` previously failed because `src/filedna/__init__.py` had no `main`).
- Docker container dashboard binding (previously bound to `127.0.0.1:0` and attempted to open a browser).
- Remaining dark-mode colors in histogram canvas, ICC strip cards, and checksum status labels.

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
