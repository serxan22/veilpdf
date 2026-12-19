"""Reversible Token Vault with AES-256-GCM encryption for safe AI workflows."""

from __future__ import annotations

import base64
import json
import os
import re
from collections import defaultdict
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from veilpdf.models import PIIMatch, PIIType

VAULT_FORMAT_VERSION = 1
PBKDF2_ITERATIONS = 480_000
_TOKEN_FINDER_RE = re.compile(r"\[([A-Z_]+_\d+)\]")


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a passphrase using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


class TokenVault:
    """Deterministic bidirectional mapping between sensitive values and safe tokens.

    Example:
        "AZ21NABZ00000000137010001944" <-> "[IBAN_1]"
    """

    def __init__(self) -> None:
        self._value_to_token: dict[str, str] = {}
        self._token_to_value: dict[str, str] = {}
        self._counters: dict[str, int] = defaultdict(int)

    def register(self, entity_type: PIIType, raw_value: str) -> str:
        """Return the deterministic placeholder token for a sensitive value."""
        key = raw_value.strip()
        if key in self._value_to_token:
            return self._value_to_token[key]

        prefix = entity_type.value
        self._counters[prefix] += 1
        token = f"[{prefix}_{self._counters[prefix]}]"
        self._value_to_token[key] = token
        self._token_to_value[token] = key
        return token

    def sanitize_text(self, text: str, matches: list[PIIMatch]) -> str:
        """Replace all detected spans in `text` with consistent placeholder tokens."""
        if not matches:
            return text

        sorted_matches = sorted(matches, key=lambda m: m.start)
        parts: list[str] = []
        cursor = 0
        for match in sorted_matches:
            if match.start < cursor:
                continue
            parts.append(text[cursor : match.start])
            token = self.register(match.entity_type, match.value)
            parts.append(token)
            cursor = match.end
        parts.append(text[cursor:])
        return "".join(parts)

    def restore_text(self, text: str) -> tuple[str, int]:
        """Restore VeilPDF placeholder tokens in an AI response back to real values.

        Returns:
            Tuple of (restored_text, replacements_count).
        """
        count = 0

        def _replace(match: re.Match[str]) -> str:
            nonlocal count
            token = match.group(0)
            if token in self._token_to_value:
                count += 1
                return self._token_to_value[token]
            return token

        restored = _TOKEN_FINDER_RE.sub(_replace, text)
        return restored, count

    @property
    def entries(self) -> dict[str, str]:
        """Return a copy of token -> original value mappings."""
        return dict(self._token_to_value)

    @property
    def size(self) -> int:
        return len(self._token_to_value)

    def save(self, path: str | Path, passphrase: str | None = None) -> Path:
        """Save vault to disk (AES-256-GCM encrypted when passphrase is provided)."""
        out_path = Path(path)
        payload = json.dumps(
            {
                "version": VAULT_FORMAT_VERSION,
                "token_to_value": self._token_to_value,
            },
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")

        if passphrase:
            salt = os.urandom(16)
            nonce = os.urandom(12)
            key = _derive_key(passphrase, salt)
            ciphertext = AESGCM(key).encrypt(nonce, payload, associated_data=b"veilpdf-v1")
            envelope = {
                "version": VAULT_FORMAT_VERSION,
                "encrypted": True,
                "kdf": "PBKDF2-HMAC-SHA256",
                "iterations": PBKDF2_ITERATIONS,
                "cipher": "AES-256-GCM",
                "salt_b64": base64.b64encode(salt).decode("ascii"),
                "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            }
            out_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        else:
            envelope = {
                "version": VAULT_FORMAT_VERSION,
                "encrypted": False,
                "token_to_value": self._token_to_value,
            }
            out_path.write_text(
                json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        return out_path

    @classmethod
    def load(cls, path: str | Path, passphrase: str | None = None) -> TokenVault:
        """Load a saved `.veil` vault from disk."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("encrypted"):
            if not passphrase:
                raise ValueError(
                    "This vault is encrypted. Provide --passphrase to unlock it."
                )
            salt = base64.b64decode(data["salt_b64"])
            nonce = base64.b64decode(data["nonce_b64"])
            ciphertext = base64.b64decode(data["ciphertext_b64"])
            key = _derive_key(passphrase, salt)
            try:
                plaintext = AESGCM(key).decrypt(
                    nonce, ciphertext, associated_data=b"veilpdf-v1"
                )
            except Exception as exc:
                raise ValueError("Invalid passphrase or corrupted vault file.") from exc
            inner = json.loads(plaintext.decode("utf-8"))
            mapping = inner["token_to_value"]
        else:
            mapping = data["token_to_value"]

        vault = cls()
        for token, original in mapping.items():
            vault._token_to_value[token] = original
            vault._value_to_token[original] = token
            prefix_match = re.match(r"^\[([A-Z_]+)_(\d+)\]$", token)
            if prefix_match:
                prefix, num = prefix_match.group(1), int(prefix_match.group(2))
                vault._counters[prefix] = max(vault._counters[prefix], num)
        return vault
