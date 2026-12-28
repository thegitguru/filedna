# FileDNA Forensic Interpretation & Confidence Standards

Heuristic findings are indicators for review, not definitive proof.

## Recommended Interpretation Labels

| Analysis | Appropriate Interpretation |
| :--- | :--- |
| SHA-256 | Calculated file digest |
| EXIF | Embedded metadata |
| ELA | Compression inconsistency visualization |
| Clone detection | Potentially repeated image regions |
| Entropy | Statistical byte distribution |
| AI-origin metadata | Available provenance indicators |
| Signature identification | Detected file format |
| Risk score | Heuristic assessment |
| Missing metadata | Metadata unavailable or removed |
| Duplicate detection | Complete-file digest match |

## Analysis Confidence System

- **Verified** — Directly calculated or successfully validated.
- **Observed** — Information extracted from file contents.
- **Heuristic** — Pattern-based interpretation.
- **Inconclusive** — Insufficient evidence.
- **Unavailable** — Required capability or dependency missing.
