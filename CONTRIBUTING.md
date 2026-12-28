# Contributing to FileDNA

Thank you for contributing to FileDNA!

## Development Setup

```bash
git clone https://github.com/thegitguru/filedna.git
cd filedna
pip install -e ".[forensics,dev]"
```

Supported Python versions: `3.10`, `3.11`, `3.12`, `3.13`.

## Project Conventions

- Follow the modular layout under `src/filedna/` (`core/`, `analyzers/`, `decoders/`, `imaging/`, `services/`, `web/`).
- Keep forensic labels aligned with [docs/FORENSIC_INTERPRETATION.md](docs/FORENSIC_INTERPRETATION.md) — avoid presenting heuristic findings as definitive proof.
- Add or update unit tests in `tests/` for bug fixes and new capabilities.
- Keep commits focused and descriptive.

## Running Checks Before Opening a PR

```bash
python -m unittest discover -s tests -v
python -m py_compile filedna.py api/index.py src/filedna/services/server.py src/filedna/core/http_common.py
node --check src/filedna/web/js/app.js
node --check src/filedna/sw.js
node --check src/filedna/web/workers/search.worker.js
node --check src/filedna/web/workers/entropy.worker.js
```

## Pull Request Process

1. Fork the repository and create a feature branch.
2. Fill out the pull request template, including verification steps performed.
3. Wait for GitHub Actions CI checks (Windows, Ubuntu, macOS) to pass.
