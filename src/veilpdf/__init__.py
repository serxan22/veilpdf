"""VeilPDF: 100% local PDF sanitizer, leak auditor, and reversible PII vault."""

from veilpdf.auditor import audit_pdf
from veilpdf.detector import PIIDetector
from veilpdf.models import (
    AuditReport,
    FakeRedactionLeak,
    PIIMatch,
    PIIType,
    RedactionReport,
    RedactionStyle,
)
from veilpdf.pdf_engine import sanitize_pdf
from veilpdf.vault import TokenVault

__version__ = "0.1.0"

__all__ = [
    "AuditReport",
    "FakeRedactionLeak",
    "PIIDetector",
    "PIIMatch",
    "PIIType",
    "RedactionReport",
    "RedactionStyle",
    "TokenVault",
    "__version__",
    "audit_pdf",
    "sanitize_pdf",
]
