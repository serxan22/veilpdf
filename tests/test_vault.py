"""Unit tests for reversible TokenVault and AES-256-GCM encryption."""

import tempfile
import unittest
from pathlib import Path

from veilpdf.detector import PIIDetector
from veilpdf.vault import TokenVault


class TestTokenVault(unittest.TestCase):
    def test_sanitize_and_restore_roundtrip(self) -> None:
        text = (
            "Client: Leyla Huseynova (leyla@example.az). "
            "Repeat email: leyla@example.az. IBAN: AZ21NABZ00000000137010001944."
        )
        detector = PIIDetector()
        matches = detector.detect(text)
        vault = TokenVault()

        sanitized = vault.sanitize_text(text, matches)
        self.assertNotIn("Leyla Huseynova", sanitized)
        self.assertNotIn("leyla@example.az", sanitized)
        self.assertNotIn("AZ21NABZ00000000137010001944", sanitized)
        # Same email maps deterministically to the same token twice
        self.assertEqual(sanitized.count("[EMAIL_1]"), 2)

        ai_reply = "Pay [PERSON_1] at [IBAN_1] and notify [EMAIL_1]."
        restored, count = vault.restore_text(ai_reply)
        self.assertEqual(count, 3)
        self.assertIn("Leyla Huseynova", restored)
        self.assertIn("AZ21NABZ00000000137010001944", restored)
        self.assertIn("leyla@example.az", restored)

    def test_encrypted_vault_save_load_and_wrong_passphrase(self) -> None:
        detector = PIIDetector()
        vault = TokenVault()
        text = "Email: secret@example.com"
        vault.sanitize_text(text, detector.detect(text))

        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "test.veil"
            vault.save(vault_path, passphrase="correct-horse-battery")

            # Raw file on disk must not expose plaintext secret
            raw_disk = vault_path.read_text(encoding="utf-8")
            self.assertNotIn("secret@example.com", raw_disk)

            # Wrong passphrase fails cleanly
            with self.assertRaises(ValueError):
                TokenVault.load(vault_path, passphrase="wrong-password")

            # Missing passphrase fails cleanly
            with self.assertRaises(ValueError):
                TokenVault.load(vault_path)

            # Correct passphrase restores full mapping
            loaded = TokenVault.load(vault_path, passphrase="correct-horse-battery")
            restored, count = loaded.restore_text("Reply to [EMAIL_1]")
            self.assertEqual(count, 1)
            self.assertEqual(restored, "Reply to secret@example.com")


if __name__ == "__main__":
    unittest.main()
