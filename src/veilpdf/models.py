"""Data models for VeilPDF detection, redaction, vaulting, and auditing."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class PIIType(str, Enum):
    """Supported sensitive entity types."""

    IBAN = "IBAN"
    CARD = "CARD"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    AZ_FIN = "AZ_FIN"
    AZ_VOEN = "AZ_VOEN"
    SSN = "SSN"
    PASSPORT = "PASSPORT"
    IP_ADDR = "IP_ADDR"
    PERSON = "PERSON"
    AMOUNT = "AMOUNT"
    CUSTOM = "CUSTOM"


class RedactionStyle(str, Enum):
    """Visual style applied to redacted PDF spans."""

    TOKEN = "token"  # Dark badge with crisp placeholder token (e.g., [IBAN_1])
    BLACK = "black"  # Solid opaque black bar


class PIIMatch(BaseModel):
    """A single detected PII span in text."""

    entity_type: PIIType
    value: str
    start: int
    end: int
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    rule: str = "pattern"


class RedactionReport(BaseModel):
    """Summary returned after sanitizing a PDF."""

    input_path: str
    output_pdf_path: str
    output_text_path: str | None = None
    vault_path: str | None = None
    pages_processed: int = 0
    total_matches: int = 0
    unique_entities: int = 0
    entity_counts: dict[str, int] = Field(default_factory=dict)
    metadata_fields_stripped: int = 0
    annotations_stripped: int = 0
    verified_zero_leaks: bool = False


class FakeRedactionLeak(BaseModel):
    """A text span found hidden underneath a dark filled rectangle."""

    page: int
    text: str
    bbox: tuple[float, float, float, float]
    rect_bbox: tuple[float, float, float, float]
    overlap_ratio: float


class ExposedPIIFinding(BaseModel):
    """An unredacted PII item discovered during a PDF audit."""

    page: int
    entity_type: PIIType
    masked_preview: str
    rule: str


class AuditReport(BaseModel):
    """Security audit result for a PDF file."""

    file_path: str
    pages_scanned: int
    privacy_score: int = Field(ge=0, le=100)
    passed: bool
    fake_redaction_leaks: list[FakeRedactionLeak] = Field(default_factory=list)
    exposed_pii: list[ExposedPIIFinding] = Field(default_factory=list)
    metadata_exposed: dict[str, str] = Field(default_factory=dict)
    has_xmp_metadata: bool = False
    annotation_count: int = 0
    warnings: list[str] = Field(default_factory=list)
