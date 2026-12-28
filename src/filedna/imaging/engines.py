"""Optional image/media extraction engine detection with graceful fallbacks."""

import importlib.util
import shutil


def _has_module(name):
    return importlib.util.find_spec(name) is not None


def detect_engines():
    """Return availability status of supported image and media extraction engines."""
    return {
        "pillow": _has_module("PIL"),
        "exiftool": shutil.which("exiftool") is not None,
        "ffprobe": shutil.which("ffprobe") is not None,
        "exifread": _has_module("exifread"),
        "pillow_heif": _has_module("pillow_heif"),
        "rawpy": _has_module("rawpy"),
        "numpy": _has_module("numpy"),
        "opencv": _has_module("cv2"),
        "c2pa": _has_module("c2pa"),
    }
