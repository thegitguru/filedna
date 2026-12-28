# FileDNA Forensic Accuracy Validation Protocol

**Version under test:** `v1.0.0`

This document tracks independent validation of FileDNA's forensic outputs against known reference corpora and external tools. Do not record unverified claims here.

## Validation Scope

| Capability | Reference Tool / Corpus | Expected Result | Confidence Tier | Status |
| :--- | :--- | :--- | :--- | :--- |
| SHA-256 / SHA-1 / MD5 digests | `sha256sum`, `sha1sum`, `md5sum`, `hashlib` | Exact bit-for-bit match | Verified | Automated in `tests/test_checks.py` |
| Duplicate detection | Mixed-size + shared-prefix test sets | Zero false positives on differing tails | Verified | Incremental `Sha256Stream` verified against Node `crypto` |
| Format identification | Curated PE, ELF, PDF, PNG, JPEG, GIF, ZIP, SQLite samples | Accurate header-based format detection | Observed | Automated in `tests/test_checks.py` |
| Archive security | Synthetic ZIP with `../../` traversal and `.exe` entry | Flagged in `Observations` | Observed | Automated in `tests/test_regression_security.py` |
| Image forensics (ELA / Clone / Noise) | Public edited vs. unedited camera originals (e.g., CASIA / NIST MFC) | Qualitative review documenting true & false positives | Heuristic | Pending external review |
| EXIF / GPS extraction | Camera-original JPEGs with known GPS tags | Accurate coordinate extraction and opt-in display | Observed | Pending external corpus run |

## How to Submit a Validation Report

1. Clone FileDNA at a tagged release (e.g., `git checkout v1.0.0`).
2. Record OS, Python version, installed package versions (`pip freeze`), and the dataset identifier.
3. Compare FileDNA's JSON report (`python filedna.py analyze <file> --json`) against your reference tool.
4. Open a GitHub issue with any discrepancy, false positive, or false negative.
