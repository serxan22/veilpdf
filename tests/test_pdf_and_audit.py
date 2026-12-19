"""End-to-end tests for PDF sanitization, metadata stripping, and fake-redaction auditing."""

import tempfile
import unittest
from pathlib import Path

from pypdf import PdfReader

from tests.helpers import create_fake_redacted_pdf, create_sample_contract_pdf
from veilpdf.auditor import audit_pdf
from veilpdf.detector import PIIDetector
from veilpdf.models import RedactionStyle
from veilpdf.pdf_engine import sanitize_pdf
from veilpdf.vault import TokenVault


class TestPDFEngineAndAuditor(unittest.TestCase):
    def test_auditor_catches_fake_black_box_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_pdf = create_fake_redacted_pdf(Path(tmp) / "fake.pdf")
            report = audit_pdf(fake_pdf)

            self.assertFalse(report.passed)
            self.assertGreaterEqual(len(report.fake_redaction_leaks), 1)
            self.assertGreaterEqual(len(report.exposed_pii), 1)
            self.assertLess(report.privacy_score, 80)

    def test_sanitize_destroys_pii_strips_metadata_and_passes_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            raw_pdf = create_sample_contract_pdf(tmp_dir / "raw.pdf")
            safe_pdf = tmp_dir / "safe.pdf"
            safe_txt = tmp_dir / "safe.txt"
            vault_path = tmp_dir / "safe.veil"

            report, _ = sanitize_pdf(
                raw_pdf,
                safe_pdf,
                output_text_path=safe_txt,
                vault_path=vault_path,
                passphrase="unit-test-secret",
                style=RedactionStyle.TOKEN,
                detector=PIIDetector(include_amounts=True),
            )

            self.assertTrue(report.verified_zero_leaks)
            self.assertGreaterEqual(report.total_matches, 6)
            self.assertGreaterEqual(report.metadata_fields_stripped, 2)

            # Verify underlying PDF text no longer contains any sensitive values
            reader = PdfReader(safe_pdf)
            full_text = "\n".join(p.extract_text() or "" for p in reader.pages)
            for secret in (
                "Leyla Huseynova",
                "5K9M2LP",
                "1402345671",
                "leyla.huseynova@example.az",
                "+994 50 555 12 34",
                "AZ21NABZ00000000137010001944",
                "4500 AZN",
            ):
                self.assertNotIn(secret, full_text)

            # Verify safe prompt text contains tokens and zero raw PII
            prompt_text = safe_txt.read_text(encoding="utf-8")
            self.assertIn("[IBAN_1]", prompt_text)
            self.assertNotIn("AZ21NABZ00000000137010001944", prompt_text)

            # Verify the sanitized PDF passes the Leak Auditor with 0 leaks & 0 exposed PII
            audit = audit_pdf(safe_pdf)
            self.assertTrue(audit.passed, f"Unexpected audit failure: {audit.warnings}")
            self.assertEqual(len(audit.fake_redaction_leaks), 0)
            self.assertEqual(len(audit.exposed_pii), 0)

            # Verify encrypted vault restores a simulated AI reply cleanly
            loaded_vault = TokenVault.load(vault_path, passphrase="unit-test-secret")
            restored, count = loaded_vault.restore_text(
                "Wire [AMOUNT_1] to [IBAN_1] for [PERSON_1]."
            )
            self.assertEqual(count, 3)
            self.assertIn("4500 AZN", restored)
            self.assertIn("AZ21NABZ00000000137010001944", restored)
            self.assertIn("Leyla Huseynova", restored)


if __name__ == "__main__":
    unittest.main()
