# FileDNA Roadmap

## Completed in v1.0.0
- Modular package structure (`core/`, `analyzers/`, `decoders/`, `imaging/`, `services/`, `web/`).
- Incremental chunk-based SHA-256 hashing with batch progress and cancellation.
- Sortable batch triage dashboard, accurate duplicate detection, and CSV/JSON export.
- Interactive image comparison slider, metadata removal preview, Evidence Timeline, File Structure Tree, and opt-in EXIF GPS card.
- `pyproject.toml`, pinned `requirements-lock.txt`, 18 automated tests, and cross-platform CI.
- 5-tier Analysis Confidence System and public developer API documentation (`docs/API.md`).

## Planned
- Compiled WebAssembly (`.wasm`) acceleration kernels for `entropy.worker.js`.
- Automated Playwright end-to-end browser tests in CI.
- Expanded localization bundles in `src/filedna/web/locales/`.
- Standalone signed Windows desktop installers and published GitHub Releases.
