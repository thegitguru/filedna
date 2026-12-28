"""Backward-compatible wrapper for the FileDNA CLI."""

import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.filedna.cli import (
    analyze_file,
    compare_files,
    create_baseline,
    export_html_report,
    inspect,
    launch,
    main,
    scan_folder,
    server,
    verify_baseline,
)

__all__ = [
    "analyze_file",
    "compare_files",
    "create_baseline",
    "export_html_report",
    "inspect",
    "launch",
    "main",
    "scan_folder",
    "server",
    "verify_baseline",
]

if __name__ == "__main__":
    raise SystemExit(main())
