# Security Policy

## Privacy & Zero-Telemetry Guarantee

VeilPDF is designed to operate **100% offline**:

- No outbound network requests are made during detection, redaction, auditing, or vault restoration.
- No telemetry, analytics, or crash reports are collected.
- Vault files (`.veil`) encrypted with a passphrase use **AES-256-GCM** with **PBKDF2-HMAC-SHA256** (480,000 iterations) and per-file random salts and nonces.

## Reporting a Vulnerability

If you discover a redaction bypass, leak-detection false negative, or cryptographic issue:

1. **Do not** open a public GitHub issue with an exploit sample containing real personal data.
2. Report the issue privately via GitHub Security Advisories or contact the maintainer directly.
3. Include a minimal synthetic PDF or text sample that reproduces the issue.
