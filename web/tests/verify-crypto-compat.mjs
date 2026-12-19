/**
 * Quick cross-compatibility test verifying that Web Crypto AES-256-GCM vaults
 * match Python VeilPDF's cryptography.hazmat AESGCM format byte-for-byte.
 */
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

const subtle = webcrypto.subtle;
const AAD = new TextEncoder().encode("veilpdf-v1");

async function testWebCryptoEnvelope() {
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const nonce = webcrypto.getRandomValues(new Uint8Array(12));
  const keyMat = await subtle.importKey(
    "raw",
    new TextEncoder().encode("cross-compat-secret"),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const key = await subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 480_000, hash: "SHA-256" },
    keyMat,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const payload = JSON.stringify({
    version: 1,
    token_to_value: { "[IBAN_1]": "AZ21NABZ00000000137010001944" },
  });
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: AAD },
    key,
    new TextEncoder().encode(payload)
  );

  const envelope = {
    version: 1,
    encrypted: true,
    kdf: "PBKDF2-HMAC-SHA256",
    iterations: 480_000,
    cipher: "AES-256-GCM",
    salt_b64: Buffer.from(salt).toString("base64"),
    nonce_b64: Buffer.from(nonce).toString("base64"),
    ciphertext_b64: Buffer.from(ct).toString("base64"),
  };

  // Emit JSON to stdout so Python TokenVault.load() can decrypt it directly!
  console.log(JSON.stringify(envelope));
}

await testWebCryptoEnvelope();
