"""Extensible offline device identification database.

Maps verified manufacturer/model identifiers to commercial device names.
Clearly distinguishes device-level marketing names from verified sensor hardware
(never assumes which lens/sensor module captured an image without EXIF evidence).
"""

DEVICE_MAP = {
    # OnePlus
    ("oneplus", "le2101"): "OnePlus 9R",
    ("oneplus", "le2111"): "OnePlus 9",
    ("oneplus", "le2121"): "OnePlus 9 Pro",
    ("oneplus", "ne2211"): "OnePlus 10 Pro",
    ("oneplus", "cph2447"): "OnePlus 11",
    ("oneplus", "cph2573"): "OnePlus 12",
    ("oneplus", "cph2585"): "OnePlus 12R",
    ("oneplus", "cph2645"): "OnePlus 13",
    ("oneplus", "ac2001"): "OnePlus Nord",
    # Apple iPhone
    ("apple", "iphone 12"): "iPhone 12",
    ("apple", "iphone 13"): "iPhone 13",
    ("apple", "iphone 13 pro"): "iPhone 13 Pro",
    ("apple", "iphone 14"): "iPhone 14",
    ("apple", "iphone 14 pro"): "iPhone 14 Pro",
    ("apple", "iphone 15"): "iPhone 15",
    ("apple", "iphone 15 pro"): "iPhone 15 Pro",
    ("apple", "iphone 15 pro max"): "iPhone 15 Pro Max",
    ("apple", "iphone 16"): "iPhone 16",
    ("apple", "iphone 16 pro"): "iPhone 16 Pro",
    # Samsung Galaxy
    ("samsung", "sm-s901b"): "Samsung Galaxy S22",
    ("samsung", "sm-s908b"): "Samsung Galaxy S22 Ultra",
    ("samsung", "sm-s911b"): "Samsung Galaxy S23",
    ("samsung", "sm-s918b"): "Samsung Galaxy S23 Ultra",
    ("samsung", "sm-s921b"): "Samsung Galaxy S24",
    ("samsung", "sm-s928b"): "Samsung Galaxy S24 Ultra",
    # Google Pixel
    ("google", "pixel 6"): "Google Pixel 6",
    ("google", "pixel 6 pro"): "Google Pixel 6 Pro",
    ("google", "pixel 7"): "Google Pixel 7",
    ("google", "pixel 7 pro"): "Google Pixel 7 Pro",
    ("google", "pixel 8"): "Google Pixel 8",
    ("google", "pixel 8 pro"): "Google Pixel 8 Pro",
    ("google", "pixel 9"): "Google Pixel 9",
    ("google", "pixel 9 pro"): "Google Pixel 9 Pro",
    # Nothing
    ("nothing", "a063"): "Nothing Phone (1)",
    ("nothing", "a065"): "Nothing Phone (2)",
    ("nothing", "a142"): "Nothing Phone (2a)",
    # Xiaomi
    ("xiaomi", "2211133g"): "Xiaomi 13",
    ("xiaomi", "2210132g"): "Xiaomi 13 Pro",
    ("xiaomi", "23127pn0cg"): "Xiaomi 14",
    ("xiaomi", "24030pn60g"): "Xiaomi 14 Ultra",
    # Realme / Oppo
    ("oppo", "cph2449"): "OPPO Find N2 Flip",
    ("oppo", "cph2573"): "OnePlus 12",
    ("realme", "rmx3851"): "Realme GT 6",
}


def lookup_commercial_name(make, model):
    """Return commercial device name if verified in offline DB, else None."""
    if not make or not model:
        return None
    m_key = str(make).strip().lower()
    mod_key = str(model).strip().lower()
    if (m_key, mod_key) in DEVICE_MAP:
        return DEVICE_MAP[(m_key, mod_key)]
    for (dm, dmod), commercial in DEVICE_MAP.items():
        if dm in m_key and dmod == mod_key:
            return commercial
    return None
