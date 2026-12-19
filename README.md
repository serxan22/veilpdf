# VeilPDF

**Sanitize PDFs & contracts 100% locally before pasting into ChatGPT or Claude — and restore the real data when AI replies.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Offline](https://img.shields.io/badge/Network-0%20Outbound%20Bytes-16a34a.svg)](SECURITY.md)

* **Live Offline Web App:** [https://veilpdfpr.vercel.app]((https://veilpdfpr.vercel.app)) *(0 backend calls — verify in DevTools → Network tab)*
* **Python CLI & Library:** `pip install -e .` (full batch automation, CI/CD audit exit codes, cross-compatible `.veil` vaults)

VeilPDF is a zero-cloud PDF privacy toolkit with three core capabilities:

1. **True Zero-Leak Redaction** — Destructively scrubs sensitive strings from the PDF (not fake black rectangles over copyable text) and strips hidden `/Info`, XMP `/Metadata`, and annotations.
2. **Reversible AI Vault (`.veil`)** — Replaces PII with consistent typed tokens (`[PERSON_1]`, `[IBAN_1]`, `[AZ_FIN_1]`, `[EMAIL_1]`) stored locally with **AES-256-GCM** encryption (100% wire-compatible between the Browser Web App and Python CLI). Paste sanitized text into any LLM, then restore the real values in one click or command.
3. **Fake-Redaction Leak Auditor** — Drop *any* PDF into the web app or `veilpdf audit` to catch selectable text hidden underneath black boxes, exposed PII, and leaked metadata.

> **Demo GIF placeholder:** Record a 10-second screen capture of the Web App or `veilpdf demo` and embed it here (`![VeilPDF Demo](docs/demo.gif)`).

---

## Why VeilPDF?

| Capability | VeilPDF | Adobe Acrobat Pro | Online PDF Redactors | Manual Find & Replace |
| --- | --- | --- | --- | --- |
| **100% Offline (Zero Cloud)** | Yes (Browser + CLI) | Yes | No (uploads files) | Yes |
| **Destroys Underlying PDF Bytes** | Yes | Yes | Varies | N/A |
| **Reversible AI Token Vault** | Yes (AES-256-GCM) | No | No | No |
| **Fake-Redaction Leak Auditor** | Yes | No | No | No |
| **Checksum Validation (IBAN/Luhn)** | Yes | No | No | No |
| **Price** | Free (MIT) | Paid subscription | Freemium / Paid | Free (error-prone) |

---

## Quickstart (Web App — 100% Client-Side)

```bash
cd web
npm install
npm run dev
```

To deploy to Vercel: import this repository on [vercel.com/new](https://vercel.com/new) and set **Root Directory** to `web`.

---

## Quickstart (Python CLI)

```bash
git clone https://github.com/serxan22/veilpdf.git
cd veilpdf
pip install -e ".[dev]"
veilpdf demo
```

### Sanitize a PDF + Export Safe AI Prompt + Encrypted Vault

```bash
veilpdf sanitize contract.pdf \
  -o contract.safe.pdf \
  --text-out contract.safe.txt \
  --vault contract.veil \
  --passphrase "my-local-secret"
```

### Restore Real Values in an AI Reply

```bash
veilpdf restore ai_reply.md \
  --vault contract.veil \
  --passphrase "my-local-secret" \
  -o final_review.md
```

### Audit Any PDF for Fake Black-Box Redactions & Leaks

```bash
veilpdf audit suspect_document.pdf
veilpdf audit suspect_document.pdf --json   # CI/CD friendly (exit code 1 on FAIL)
```

---

## Supported Offline PII Detectors

- **IBAN** — Validated via ISO 7064 mod-97-10 checksum & country length table (`AZ`, `TR`, `DE`, `GB`, `FR`, etc.)
- **Payment Cards** — Validated via Luhn mod-10 checksum
- **Emails & IPv4 Addresses** — Strict format validation
- **Phone Numbers** — International (`+1`, `+44`, etc.) & Azerbaijan (`+994`, `050/051/055/070/077/099/010`)
- **Azerbaijan FIN (`FİN`) & VÖEN** — Context-anchored with official character-set and suffix validation
- **Passports & US SSNs** — Context-anchored patterns
- **Person Names** — Context-aware contract labels (`Client:`, `Director:`, `Müştəri:`, `İcraçı:`, `Mr./Ms./Dr.`)
- **Custom Literals & Regex Rules** — Full Python API, CLI, and Web UI support

---

## Roadmap

- [x] **Phase 1:** Offline Python PII engine, true PDF stream scrubber, Fake-Redaction Leak Auditor, AES-256-GCM reversible `.veil` vault, Rich CLI, CI & tests.
- [x] **Phase 2:** 100% client-side browser Web App (`web/`, Vite + React + TypeScript, Vercel-ready, cross-compatible `.veil` encryption).
- [ ] **Phase 3:** Optional local ONNX NER model & MCP Server (`veilpdf-mcp`) for Claude Desktop / Cursor.

## License

MIT License — see [LICENSE](LICENSE).
