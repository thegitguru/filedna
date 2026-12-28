"""Camera & Image Intelligence: safe EXIF normalization, photography formatting, and image properties."""

import math
from fractions import Fraction

from .devices import lookup_commercial_name

EXPOSURE_PROGRAMS = {
    0: "Not defined",
    1: "Manual",
    2: "Program AE",
    3: "Aperture Priority",
    4: "Shutter Priority",
    5: "Creative (Slow speed)",
    6: "Action (High speed)",
    7: "Portrait mode",
    8: "Landscape mode",
}

METERING_MODES = {
    0: "Unknown",
    1: "Average",
    2: "Center-weighted average",
    3: "Spot",
    4: "Multi-spot",
    5: "Pattern / Multi-zone",
    6: "Partial",
}

ORIENTATIONS = {
    1: "Normal (0°)",
    2: "Mirrored horizontal",
    3: "Rotated 180°",
    4: "Mirrored vertical",
    5: "Mirrored horizontal & rotated 270° CW",
    6: "Rotated 90° CW",
    7: "Mirrored horizontal & rotated 90° CW",
    8: "Rotated 270° CW",
}


def safe_float(val):
    """Convert EXIF rational or numeric value to finite float, or None on zero-denominator/NaN/Inf."""
    if val is None or isinstance(val, bool):
        return None
    try:
        if hasattr(val, "denominator") and val.denominator == 0:
            return None
        f = float(val)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def decode_exif_bytes(val):
    """Decode binary EXIF values safely without exposing raw Python b'\\x00' repr."""
    if isinstance(val, (bytes, bytearray)):
        cleaned = bytes(val).replace(b"\x00", b"").strip()
        if not cleaned:
            return "Not available"
        if cleaned.startswith(b"ASCII"):
            cleaned = cleaned[5:].strip()
        txt = cleaned.decode("utf-8", errors="ignore").strip()
        if txt and all(32 <= ord(c) < 127 for c in txt):
            return txt
        return cleaned.hex(" ")
    if val is None:
        return "Not available"
    s = str(val).strip()
    return s if s else "Not available"


def format_shutter_speed(val):
    f = safe_float(val)
    if f is None or f <= 0:
        return "Not available"
    if f >= 1:
        return f"{f:.2f} s".rstrip("0").rstrip(".") + (" s" if not f"{f:.2f}".endswith("s") else "")
    frac = Fraction(f).limit_denominator(16000)
    return f"{frac.numerator}/{frac.denominator} s"


def format_aperture(val):
    f = safe_float(val)
    if f is None or f <= 0:
        return "Not available"
    return f"f/{f:.1f}"


def format_focal_length(val):
    f = safe_float(val)
    if f is None or f <= 0:
        return "Not available"
    return f"{f:.1f} mm"


def format_flash(val):
    if val is None:
        return "Not available"
    try:
        code = int(val)
    except (TypeError, ValueError):
        return str(val)
    fired = bool(code & 1)
    return "Fired" if fired else "Did not fire"


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a or 1


def build_camera_intelligence(im, raw_bytes, exif_dict=None, gps_dict=None):
    """Build structured Camera & Device, Photography Settings, and Image Properties summary."""
    exif_dict = exif_dict or {}
    gps_dict = gps_dict or {}

    make = exif_dict.get("Make") or None
    model = exif_dict.get("Model") or None
    commercial = lookup_commercial_name(make, model)
    lens_model = exif_dict.get("LensModel") or exif_dict.get("LensSpecification") or None
    software = exif_dict.get("Software") or None
    capture_dt = (
        exif_dict.get("DateTimeOriginal")
        or exif_dict.get("DateTimeDigitized")
        or exif_dict.get("DateTime")
        or None
    )

    w, h = im.size
    mp = round((w * h) / 1_000_000.0, 2)
    g = _gcd(w, h)
    aspect = f"{w // g}:{h // g}" if w and h else "Not available"
    channels = len(im.getbands())
    uncompressed = w * h * channels
    comp_ratio = round(uncompressed / max(1, len(raw_bytes)), 2)

    iso_raw = exif_dict.get("ISOSpeedRatings") or exif_dict.get("PhotographicSensitivity")
    iso_val = f"ISO {iso_raw}" if iso_raw not in (None, "", "Not available") else "Not available"

    ori_raw = exif_dict.get("Orientation")
    try:
        ori_label = ORIENTATIONS.get(int(ori_raw), str(ori_raw)) if ori_raw is not None else "Not available"
    except (TypeError, ValueError):
        ori_label = str(ori_raw)

    ep_raw = exif_dict.get("ExposureProgram")
    try:
        ep_label = EXPOSURE_PROGRAMS.get(int(ep_raw), str(ep_raw)) if ep_raw is not None else "Not available"
    except (TypeError, ValueError):
        ep_label = str(ep_raw)

    mm_raw = exif_dict.get("MeteringMode")
    try:
        mm_label = METERING_MODES.get(int(mm_raw), str(mm_raw)) if mm_raw is not None else "Not available"
    except (TypeError, ValueError):
        mm_label = str(mm_raw)

    return {
        "device": {
            "manufacturer": make or "Not available",
            "model": model or "Not available",
            "commercial_name": commercial or (f"{make} {model}".strip() if (make or model) else "Not available"),
            "commercial_name_source": "Inferred" if commercial else ("Extracted" if (make or model) else "Unavailable"),
            "lens": lens_model or "Not available",
            "software": software or "Not available",
        },
        "photography": {
            "iso": iso_val,
            "aperture": format_aperture(exif_dict.get("FNumber")),
            "shutter_speed": format_shutter_speed(exif_dict.get("ExposureTime")),
            "focal_length": format_focal_length(exif_dict.get("FocalLength")),
            "focal_length_35mm": format_focal_length(exif_dict.get("FocalLengthIn35mmFilm")),
            "flash": format_flash(exif_dict.get("Flash")),
            "exposure_program": ep_label,
            "metering_mode": mm_label,
            "capture_time": capture_dt or "Not available",
        },
        "image_properties": {
            "dimensions": f"{w} × {h} px",
            "megapixels": f"{mp} MP",
            "aspect_ratio": aspect,
            "orientation": ori_label,
            "format": im.format or "Not available",
            "color_mode": im.mode,
            "channels": channels,
            "has_alpha": "A" in im.getbands(),
            "file_size_bytes": len(raw_bytes),
            "uncompressed_bytes": uncompressed,
            "compression_ratio": f"{comp_ratio}:1",
        },
        "location_status": (
            f"{gps_dict['Latitude']}, {gps_dict['Longitude']}"
            if "Latitude" in gps_dict and "Longitude" in gps_dict
            else gps_dict.get("Status", "Not available")
        ),
    }
