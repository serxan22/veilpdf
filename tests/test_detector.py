"""Unit tests for the offline hybrid PII detector."""

import unittest

from veilpdf.detector import PIIDetector
from veilpdf.models import PIIType


class TestPIIDetector(unittest.TestCase):
    def test_detects_global_and_azerbaijani_entities(self) -> None:
        text = (
            "Client: Leyla Huseynova\n"
            "FIN: 5K9M2LP\n"
            "VOEN: 1402345671\n"
            "Email: leyla@example.az\n"
            "Phone: +994 50 555 12 34\n"
            "IBAN: AZ21NABZ00000000137010001944\n"
            "Fee: 4500 AZN\n"
        )
        detector = PIIDetector(include_amounts=True)
        matches = detector.detect(text)
        found_types = {m.entity_type for m in matches}

        self.assertIn(PIIType.PERSON, found_types)
        self.assertIn(PIIType.AZ_FIN, found_types)
        self.assertIn(PIIType.AZ_VOEN, found_types)
        self.assertIn(PIIType.EMAIL, found_types)
        self.assertIn(PIIType.PHONE, found_types)
        self.assertIn(PIIType.IBAN, found_types)
        self.assertIn(PIIType.AMOUNT, found_types)

    def test_never_redacts_allowlisted_terms_or_veil_tokens(self) -> None:
        text = "Contact [EMAIL_1] or public@company.az for support."
        detector = PIIDetector(never_redact=["public@company.az"])
        matches = detector.detect(text)
        self.assertEqual(matches, [])

    def test_always_redact_and_custom_regex(self) -> None:
        text = "Project Codename: ORION-7742 assigned to Alpha Holdings."
        detector = PIIDetector(
            always_redact=["Alpha Holdings"],
            custom_patterns={"codename": r"ORION-\d{4}"},
        )
        matches = detector.detect(text)
        values = [m.value for m in matches]
        self.assertIn("ORION-7742", values)
        self.assertIn("Alpha Holdings", values)


if __name__ == "__main__":
    unittest.main()
