# VeilPDF

**Sanitize PDFs & contracts 100% locally before pasting into ChatGPT or Claude — and restore the real data when AI replies.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Offline](https://img.shields.io/badge/Network-0%20Outbound%20Bytes-16a34a.svg)](SECURITY.md)

VeilPDF is a zero-cloud PDF privacy toolkit with three core capabilities:

1. **True Object-Level Redaction** — Destructively scrubs sensitive strings from the PDF content stream (not fake black rectangles over copyable text) and strips hidden `/Info`, XMP `/Metadata`, and annotations.
2. **Reversible AI Vault (`.veil`)** — Replaces PII with consistent typed tokens (`[PERSON_1]`, `[IBAN_1]`, `[FIN_1]`, `[EMAIL_1]`) stored locally with optional **AES-256-GCM** encryption. Paste the sanitized text into any LLM, then restore the real values in one command.
3. **Fake-Redaction Leak Auditor** — Drop *any* PDF into `veilpdf audit` to catch selectable text hidden underneath black boxes, exposed PII, and leaked metadata.

> **Demo GIF placeholder:** Drop a 10-second screen recording of `veilpdf demo` or the browser UI here before publishing (`![VeilPDF Demo](docs/demo.gif)`).

---

## Why VeilPDF?

| Capability | VeilPDF | Adobe Acrobat Pro | Online PDF Redactors | Manual Find & Replace |
| --- | --- | --- | --- | --- |
| **100% Offline (Zero Cloud)** | Yes | Yes | No (uploads files) | Yes |
| **Destroys Underlying PDF Bytes** | Yes | Yes | Varies | N/A |
| **Reversible AI Token Vault** | Yes (AES-256-GCM) | No | No | No |
| **Fake-Redaction Leak Auditor** | Yes | No | No | No |
| **Checksum Validation (IBAN/Luhn)** | Yes | No | No | No |
| **Price** | Free (MIT) | Paid subscription | Freemium / Paid | Free (error-prone) |

---

## Quickstart

```bash
git clone https://github.com/serxan22/veilpdf.git
cd veilpdf
pip install -e ".[dev]"
```

Run the built-in end-to-end demo (creates a synthetic contract + fake-redacted trap PDF, audits both, sanitizes, and restores a simulated AI reply):

```bash
veilpdf demo
```

---

## CLI Usage

### 1. Sanitize a PDF + Export Safe AI Prompt + Encrypted Vault

```bash
veilpdf sanitize contract.pdf \
  -o contract.safe.pdf \
  --text-out contract.safe.txt \
  --vault contract.veil \
  --passphrase "my-local-secret"
```

Options:
- `--style token` *(default)*: Dark pill badge showing `[IBAN_1]`, `[PERSON_1]`, etc.
- `--style black`: Pure solid black redaction bars.
- `--include-amounts`: Also redact monetary figures (`$12,500`, `4500 AZN`, `€890`).
- `--redact "Acme Holdings"`: Force-redact custom terms (repeatable).
- `--allow "Baku"`: Allowlist specific strings so they are never masked (repeatable).

### 2. Restore Real Values in an AI Reply

After pasting `contract.safe.txt` into ChatGPT/Claude and saving the response to `ai_reply.md`:

```bash
veilpdf restore ai_reply.md \
  --vault contract.veil \
  --passphrase "my-local-secret" \
  -o final_review.md
```

### 3. Audit Any PDF for Fake Black-Box Redactions & Leaks

```bash
veilpdf audit suspect_document.pdf
veilpdf audit suspect_document.pdf --json   # CI/CD friendly (exit code 1 on FAIL)
```

`veilpdf audit` inspects:
- **Fake Redactions:** Detects selectable text overlapping filled dark rectangles (`>= 40%` area overlap).
- **Exposed PII:** Scans selectable text with mathematical validators.
- **Hidden Metadata:** Checks `/Info` dictionary, embedded XMP `/Metadata` streams, and `/Annots`.

---

## Supported Offline PII Detectors

- **IBAN** — Validated via ISO 7064 mod-97-10 checksum & country length table (including `AZ`, `TR`, `DE`, `GB`, `FR`, etc.)
- **Payment Cards** — Validated via Luhn mod-10 checksum
- **Emails & IPv4 Addresses** — Strict format validation
- **Phone Numbers** — International (`+1`, `+44`, etc.) & Azerbaijan (`+994`, `050/051/055/070/077/099/010`)
- **Azerbaijan FIN (`FİN`) & VÖEN** — Context-anchored with official character-set and suffix validation
- **Passports & US SSNs** — Context-anchored patterns
- **Person Names** — Context-aware contract labels (`Client:`, `Director:`, `Müştəri:`, `İcraçı:`, `Mr./Ms./Dr.`)
- **Custom Literals & Regex Rules** — Full Python API & CLI support

---

## Python API

```python
from veilpdf import PIIDetector, RedactionStyle, TokenVault, audit_pdf, sanitize_pdf

report, vault = sanitize_pdf(
    "contract.pdf",
    "contract.safe.pdf",
    output_text_path="contract.safe.txt",
    vault_path="contract.veil",
    passphrase="secret",
    style=RedactionStyle.TOKEN,
    detector=PIIDetector(include_amounts=True),
)

assert report.verified_zero_leaks is True

audit = audit_pdf("contract.safe.pdf")
assert audit.passed and audit.privacy_score == 100

restored, count = vault.restore_text("Please wire [AMOUNT_1] to [IBAN_1].")
```

---

## Development & Tests

```bash
pytest -v
ruff check src tests
```

## Roadmap

- [x] **Phase 1:** Offline PII engine, true PDF stream scrubber, Fake-Redaction Leak Auditor, AES-256-GCM reversible `.veil` vault, Rich CLI, CI & tests.
- [ ] **Phase 2:** 100% client-side browser Web App (Vercel, zero backend, verifiable `0 bytes` in DevTools Network tab).
- [ ] **Phase 3:** Optional local ONNX NER model & MCP Server (`veilpdf-mcp`) for Claude Desktop / Cursor.

## License

MIT License — see [LICENSE](LICENSE).
