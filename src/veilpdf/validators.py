"""Mathematical and format validators to eliminate false-positive PII matches."""

from __future__ import annotations

import re

# Standard IBAN lengths by ISO 3166-1 alpha-2 country code.
IBAN_LENGTHS: dict[str, int] = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BY": 28, "BE": 16,
    "BA": 20, "BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24,
    "DK": 18, "DO": 28, "EE": 20, "FO": 18, "FI": 18, "FR": 27, "GE": 22,
    "DE": 22, "GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28, "IS": 26,
    "IQ": 23, "IE": 22, "IL": 23, "IT": 27, "JO": 30, "KZ": 20, "XK": 20,
    "KW": 30, "LV": 21, "LB": 28, "LI": 21, "LT": 20, "LU": 20, "MK": 19,
    "MT": 31, "MR": 27, "MU": 30, "MC": 27, "MD": 24, "ME": 22, "NL": 18,
    "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25, "QA": 29, "RO": 24,
    "LC": 32, "SM": 27, "ST": 25, "SA": 24, "RS": 22, "SC": 31, "SK": 24,
    "SI": 19, "ES": 24, "SE": 24, "CH": 21, "TL": 23, "TN": 24, "TR": 26,
    "UA": 29, "AE": 23, "GB": 22, "VA": 22, "VG": 24,
}

# Azerbaijani FIN excludes letters 'I' and 'O' to avoid confusion with 1 and 0.
_AZ_FIN_ALLOWED = re.compile(r"^[0-9ABCDEFGHJKLMNPQRSTUVWXYZ]{7}$")


def normalize_alnum(raw: str) -> str:
    """Remove spaces and hyphens and uppercase an identifier."""
    return re.sub(r"[\s\-]", "", raw).upper()


def is_valid_iban(raw: str) -> bool:
    """Validate an IBAN using country length check and ISO 7064 mod-97-10."""
    cleaned = normalize_alnum(raw)
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    country = cleaned[:2]
    if not country.isalpha() or not cleaned[2:4].isdigit():
        return False
    expected_len = IBAN_LENGTHS.get(country)
    if expected_len is not None and len(cleaned) != expected_len:
        return False
    if not cleaned.isalnum():
        return False

    rearranged = cleaned[4:] + cleaned[:4]
    numeric_str = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    # Iterative mod-97 avoids huge integer conversions while remaining exact.
    remainder = 0
    for ch in numeric_str:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder == 1


def is_valid_luhn(raw: str) -> bool:
    """Validate a payment card number using the Luhn checksum algorithm."""
    digits = re.sub(r"[\s\-]", "", raw)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial sequences like 0000... or 1111...
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_az_fin(raw: str) -> bool:
    """Validate an Azerbaijani Personal Identification Number (FIN / FİN)."""
    cleaned = raw.strip().upper()
    if not _AZ_FIN_ALLOWED.match(cleaned):
        return False
    has_digit = any(ch.isdigit() for ch in cleaned)
    has_alpha = any(ch.isalpha() for ch in cleaned)
    return has_digit and has_alpha


def is_valid_az_voen(raw: str) -> bool:
    """Validate an Azerbaijani Tax Identification Number (VÖEN).

    Standard VÖEN is 10 digits ending in '1' (legal entity) or '2' (individual).
    """
    digits = re.sub(r"[\s\-]", "", raw)
    return len(digits) == 10 and digits.isdigit() and digits[-1] in ("1", "2")


def is_valid_ipv4(raw: str) -> bool:
    """Validate a standard dotted-quad IPv4 address."""
    parts = raw.strip().split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        if len(part) > 1 and part.startswith("0"):
            return False
        if not (0 <= int(part) <= 255):
            return False
    return True
