"""Test helpers for generating synthetic contracts and fake-redaction trap PDFs."""

from __future__ import annotations

from pathlib import Path

from reportlab.lib.colors import black
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas as rl_canvas

SAMPLE_CONTRACT_LINES = [
    "CONFIDENTIAL SERVICE AGREEMENT",
    "Client: Leyla Huseynova",
    "FIN: 5K9M2LP",
    "VOEN: 1402345671",
    "Email: leyla.huseynova@example.az",
    "Phone: +994 50 555 12 34",
    "IBAN: AZ21NABZ00000000137010001944",
    "Fee: 4500 AZN due within 10 business days.",
]


def create_sample_contract_pdf(path: Path) -> Path:
    """Create a realistic synthetic contract PDF with PII and exposed metadata."""
    c = rl_canvas.Canvas(str(path), pagesize=A4)
    c.setAuthor("Internal Counsel")
    c.setTitle("Confidential Agreement 2026")
    c.setSubject("Client Onboarding")
    c.setFont("Helvetica", 11)
    y = 780
    for line in SAMPLE_CONTRACT_LINES:
        c.drawString(50, y, line)
        y -= 24
    c.save()
    return path


def create_fake_redacted_pdf(path: Path) -> Path:
    """Create a PDF with a textbook fake redaction (black box drawn over live IBAN text)."""
    c = rl_canvas.Canvas(str(path), pagesize=A4)
    c.setFont("Helvetica", 11)
    y = 780
    for line in SAMPLE_CONTRACT_LINES:
        c.drawString(50, y, line)
        if line.startswith("IBAN:"):
            c.setFillColor(black)
            c.rect(80, y - 3, 220, 15, stroke=0, fill=1)
        y -= 24
    c.save()
    return path
