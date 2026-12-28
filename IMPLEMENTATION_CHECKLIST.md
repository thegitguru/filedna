# FileDNA v1.0.1 Implementation Checklist

**Release Title:** Reliability, Accuracy & Distribution Update  
**Status Legend:** `[ ]` Pending · `[~]` In Progress · `[x]` Completed and Verified · `[!]` Blocked · `[-]` Already Implemented and Verified

## Phase 1 — Critical Bug Fixes
- [x] Fix installed Python CLI entry point (`filedna = "filedna.cli:main"`)
- [x] Move CLI implementation into `src/filedna/cli.py`
- [x] Preserve backward compatibility with `python filedna.py`
- [x] Fix Python package import inconsistencies
- [x] Fix Docker dashboard host/port via `FILEDNA_HOST`, `FILEDNA_PORT`, `FILEDNA_NO_BROWSER`
- [x] Configure Docker to listen on port `8000` with `HEALTHCHECK`
- [x] Include package assets (`dashboard.html`, `manifest.json`, `sw.js`, `web/**`) in `pyproject.toml`
- [x] Maintain compatibility between local and hosted Vercel deployments

## Phase 2 — Forensic Accuracy and Reliability
- [~] Separate file risk, analysis coverage, and engine availability
- [~] Prevent unavailable optional dependencies / skipped rules from increasing file risk
- [~] Add coverage statuses (`Complete`, `Partial`, `Unavailable`, `Failed`)
- [~] Maintain 5-tier interpretation classifications (`Verified`, `Observed`, `Heuristic`, `Inconclusive`, `Unavailable`)
- [~] Include version, timestamp (UTC), and coverage in exported reports
- [-] Validate file identification & hashes (`tests/test_checks.py`)
- [-] Verify complete-file duplicate detection (`app.js`, `batch.js`, `integrity.js`)

## Phase 3 — Dependency and Package Management
- [x] Update `pyproject.toml` with package data, `filedna.cli:main`, Python 3.10–3.14 compatibility
- [-] Maintain `requirements-lock.txt` and optional extras (`forensics`, `barcode`, `dev`, `all`)
- [ ] Verify wheel and sdist build with `python -m build`

## Phase 4 — Performance Optimization
- [-] Streaming FIPS 180-4 SHA-256 (`Sha256Stream`) and chunked Web Workers
- [-] Duplicate analysis result reuse (`resultCache`)
- [-] Multipart overhead check (`MULTIPART_OVERHEAD`)

## Phase 5 — Professional Light-Mode-Only UI/UX
- [ ] Permanent light-mode-only design system (`#FFFFFF`, `#F8FAFC`, `#0F172A`, `#2563EB`, `#E2E8F0`)
- [ ] Remove all dark-mode CSS, inline dark colors, dark manifest colors, and dark splash screen
- [ ] Preserve original colors inside forensic image previews
- [ ] Enforce `color-scheme: light` regardless of OS preference
- [ ] Light-mode responsive layout, copy buttons, focus-visible states, and reduced-motion support

## Phase 6 — Complete Internationalization
- [ ] Complete translations for all 9 languages (`en`, `es`, `fr`, `de`, `pt`, `hi`, `ja`, `zh`, `ru`)
- [ ] English fallback for missing keys
- [ ] Add automated translation completeness tests (`tests/test_i18n.py`)

## Phase 7 — Reporting and Case Management
- [ ] Include UTC timestamp, version, coverage, analyzer availability, optional analyst/org fields in HTML & PDF reports
- [ ] Maintain opt-in `localStorage` case storage with export/import and clear-all

## Phase 8 — PWA and Offline Support
- [ ] Update `manifest.json` with light `#FFFFFF` background/theme colors
- [ ] Bump `sw.js` cache and ensure all assets including locale JSON files are cached cleanly

## Phase 9 — Automated Testing and CI/CD
- [ ] Add tests for coverage separation, CLI entry point, i18n completeness, and light-mode-only enforcement
- [ ] Update CI workflow for Python 3.10–3.14, build check, and tests
- [ ] Run full test suite and report actual results

## Phase 10 — Open-Source Documentation
- [ ] Update `README.md`, `CHANGELOG.md`, `CITATION.cff`, `docs/API.md`

## Phase 11 — Distribution and Release
- [ ] Bump single authoritative `__version__ = "1.0.1"`
- [ ] Synchronize version across package, CLI, dashboard, API, HTML reports, `CITATION.cff`, `CHANGELOG.md`
- [ ] Prepare release notes and semantic commit message (do not push/publish without explicit request)

## Phase 12 — Final Quality Assurance
- [ ] Verify JS syntax, Python syntax, unit tests, and build verification
- [ ] Deliver concise final QA report with verified results and remaining limitations
