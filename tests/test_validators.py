"""Unit tests for mathematical and format validators."""

import unittest

from veilpdf.validators import (
    is_valid_az_fin,
    is_valid_az_voen,
    is_valid_iban,
    is_valid_ipv4,
    is_valid_luhn,
)


class TestValidators(unittest.TestCase):
    def test_valid_ibans(self) -> None:
        self.assertTrue(is_valid_iban("AZ21NABZ00000000137010001944"))
        self.assertTrue(is_valid_iban("AZ21 NABZ 0000 0000 1370 1000 1944"))
        self.assertTrue(is_valid_iban("DE89 3704 0044 0532 0130 00"))
        self.assertTrue(is_valid_iban("GB29 NWBK 6016 1331 9268 19"))

    def test_invalid_ibans_rejected(self) -> None:
        self.assertFalse(is_valid_iban("AZ21NABZ00000000137010001945"))  # bad checksum
        self.assertFalse(is_valid_iban("AZ21NABZ12345"))  # wrong length for AZ
        self.assertFalse(is_valid_iban("12345678901234567890"))

    def test_luhn_cards(self) -> None:
        self.assertTrue(is_valid_luhn("4532-0151-1283-0366"))
        self.assertFalse(is_valid_luhn("4532-0151-1283-0367"))
        self.assertFalse(is_valid_luhn("0000-0000-0000-0000"))

    def test_az_fin(self) -> None:
        self.assertTrue(is_valid_az_fin("5K9M2LP"))
        self.assertFalse(is_valid_az_fin("5I9M2LP"))  # 'I' is excluded
        self.assertFalse(is_valid_az_fin("5O9M2LP"))  # 'O' is excluded
        self.assertFalse(is_valid_az_fin("1234567"))  # digits only
        self.assertFalse(is_valid_az_fin("ABCDEFG"))  # letters only

    def test_az_voen(self) -> None:
        self.assertTrue(is_valid_az_voen("1402345671"))  # legal entity
        self.assertTrue(is_valid_az_voen("1402345672"))  # individual entrepreneur
        self.assertFalse(is_valid_az_voen("1402345679"))  # invalid suffix
        self.assertFalse(is_valid_az_voen("140234567"))   # too short

    def test_ipv4(self) -> None:
        self.assertTrue(is_valid_ipv4("192.168.1.42"))
        self.assertFalse(is_valid_ipv4("999.168.1.1"))
        self.assertFalse(is_valid_ipv4("192.168.01.1"))


if __name__ == "__main__":
    unittest.main()
