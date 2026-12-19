"""Offline hybrid PII detector with mathematical validation and local/global rules."""

from __future__ import annotations

import re
from collections.abc import Iterable
from re import Pattern

from veilpdf.models import PIIMatch, PIIType
from veilpdf.validators import (
    is_valid_az_fin,
    is_valid_az_voen,
    is_valid_iban,
    is_valid_ipv4,
    is_valid_luhn,
)

# Priority order when resolving overlapping spans (higher number wins).
ENTITY_PRIORITY: dict[PIIType, int] = {
    PIIType.CUSTOM: 100,
    PIIType.IBAN: 95,
    PIIType.CARD: 90,
    PIIType.EMAIL: 88,
    PIIType.AZ_FIN: 85,
    PIIType.AZ_VOEN: 84,
    PIIType.SSN: 82,
    PIIType.PASSPORT: 80,
    PIIType.PHONE: 75,
    PIIType.IP_ADDR: 70,
    PIIType.PERSON: 65,
    PIIType.AMOUNT: 50,
}

# Placeholder token format emitted by VeilPDF itself (never re-detected as PII).
VEIL_TOKEN_RE = re.compile(r"^\[[A-Z_]+_\d+\]$")

# Core regex patterns
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
_IBAN_CANDIDATE_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[\s\-]?[A-Z0-9]){11,30}\b"
)
_CARD_CANDIDATE_RE = re.compile(
    r"\b(?:\d{4}[\s\-]?){3}\d{3,4}\b|\b\d{13,19}\b"
)
_SSN_RE = re.compile(
    r"\b(?!000|666|9\d\d)\d{3}[\- ](?!00)\d{2}[\- ](?!0000)\d{4}\b"
)
# International & Azerbaijani mobile/landline formats
_PHONE_RE = re.compile(
    r"(?<!\w)(?:"
    r"\+994[\s\-]?(?:\(?\d{2}\)?[\s\-]?)?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}"
    r"|0(?:10|12|50|51|55|70|77|99)[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}"
    r"|\+[1-9]\d{0,2}[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{2,4}(?:[\s\-]?\d{2,4})?"
    r")(?=\s|$|[,;.)\]])"
)
_IPV4_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)

# Context-anchored patterns for AZ FIN, AZ VÖEN, Passport, and Labeled Person Names
_AZ_FIN_CONTEXT_RE = re.compile(
    r"(?i)(?:\bF[Iİ]N\b|\bF\.?[Iİ]\.?N\.?\b|Personal\s+ID|Şəxsiyyət\s+F[Iİ]N)"
    r"[\s:;#\-]{1,6}([0-9A-Za-z]{7})\b"
)
_AZ_VOEN_CONTEXT_RE = re.compile(
    r"(?i)(?:\bV[OÖ]EN\b|\bTax\s+ID\b|\bTIN\b)"
    r"[\s:;#\-]{1,6}(\d{10})\b"
)
_PASSPORT_CONTEXT_RE = re.compile(
    r"(?i)(?:\bPassport(?:\s+No\.?|\s+Number)?\b|\bPasport(?:\s+№)?\b|\bŞ/V\b)"
    r"[\s:;#\-]{1,6}([A-Z]{1,3}\d{6,9})\b"
)

# Labeled person names (English & Azerbaijani contract labels)
_NAME_WORD = r"[A-ZƏĞŞÇÖÜİ][a-zəğşçöüı'\-]{1,24}"
_PERSON_LABEL_RE = re.compile(
    r"(?:"
    r"Name|Full\s+Name|Client|Customer|Employee|Contractor|Signatory|Director|Representative|"
    r"Ad[,\s]+Soyad|Ad\s+və\s+soyad|Müştəri|İcraçı|Sifarişçi|Direktor|Rəhbər|Əməkdaş|Tərəf"
    r")[\s:;\-]{1,4}(" + _NAME_WORD + r"(?:\s+" + _NAME_WORD + r"){1,2})"
)
_HONORIFIC_PERSON_RE = re.compile(
    r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.)\s+(" + _NAME_WORD + r"(?:\s+" + _NAME_WORD + r"){1,2})"
)

# Optional monetary amounts (supports both comma-grouped like 4,500 and plain like 4500)
_NUM_PART = r"(?:\d{1,3}(?:[,\s]\d{3})+|\d+)(?:\.\d{1,2})?"
_AMOUNT_RE = re.compile(
    r"(?:(?:\$|€|£|₼)\s?" + _NUM_PART
    + r"|\b" + _NUM_PART + r"\s?(?:USD|EUR|GBP|AZN|TRY|MANAT|manat)\b)"
)


class PIIDetector:
    """Configurable, 100% offline PII detector."""

    def __init__(
        self,
        *,
        include_amounts: bool = False,
        always_redact: Iterable[str] | None = None,
        never_redact: Iterable[str] | None = None,
        custom_patterns: dict[str, str] | None = None,
    ) -> None:
        self.include_amounts = include_amounts
        self.always_redact: list[str] = [
            item.strip() for item in (always_redact or []) if item and item.strip()
        ]
        self.never_redact: set[str] = {
            item.strip().lower() for item in (never_redact or []) if item and item.strip()
        }
        self.custom_patterns: list[tuple[str, Pattern[str]]] = [
            (name, re.compile(pattern))
            for name, pattern in (custom_patterns or {}).items()
        ]

    def detect(self, text: str) -> list[PIIMatch]:
        """Detect and deduplicate all PII spans in the input text."""
        if not text:
            return []

        candidates: list[PIIMatch] = []

        # 1. Explicit always-redact literal strings (case-insensitive)
        for literal in self.always_redact:
            for m in re.finditer(re.escape(literal), text, flags=re.IGNORECASE):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.CUSTOM,
                        value=m.group(0),
                        start=m.start(),
                        end=m.end(),
                        confidence=1.0,
                        rule="always_redact",
                    )
                )

        # 2. User custom regexes
        for rule_name, compiled in self.custom_patterns:
            for m in compiled.finditer(text):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.CUSTOM,
                        value=m.group(0),
                        start=m.start(),
                        end=m.end(),
                        confidence=1.0,
                        rule=f"custom:{rule_name}",
                    )
                )

        # 3. IBAN (mod-97 validated)
        for m in _IBAN_CANDIDATE_RE.finditer(text):
            val = m.group(0).strip()
            if is_valid_iban(val):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.IBAN,
                        value=val,
                        start=m.start(),
                        end=m.start() + len(val),
                        confidence=1.0,
                        rule="iban_mod97",
                    )
                )

        # 4. Payment cards (Luhn validated)
        for m in _CARD_CANDIDATE_RE.finditer(text):
            val = m.group(0)
            if is_valid_luhn(val):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.CARD,
                        value=val,
                        start=m.start(),
                        end=m.end(),
                        confidence=0.99,
                        rule="card_luhn",
                    )
                )

        # 5. Emails
        for m in _EMAIL_RE.finditer(text):
            candidates.append(
                PIIMatch(
                    entity_type=PIIType.EMAIL,
                    value=m.group(0),
                    start=m.start(),
                    end=m.end(),
                    confidence=0.99,
                    rule="email_regex",
                )
            )

        # 6. Azerbaijani FIN (context-anchored + character set check)
        for m in _AZ_FIN_CONTEXT_RE.finditer(text):
            fin_val = m.group(1)
            if is_valid_az_fin(fin_val):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.AZ_FIN,
                        value=fin_val,
                        start=m.start(1),
                        end=m.end(1),
                        confidence=0.98,
                        rule="az_fin_context",
                    )
                )

        # 7. Azerbaijani VÖEN (context-anchored + 10-digit suffix check)
        for m in _AZ_VOEN_CONTEXT_RE.finditer(text):
            voen_val = m.group(1)
            if is_valid_az_voen(voen_val):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.AZ_VOEN,
                        value=voen_val,
                        start=m.start(1),
                        end=m.end(1),
                        confidence=0.98,
                        rule="az_voen_context",
                    )
                )

        # 8. Passport numbers (context-anchored)
        for m in _PASSPORT_CONTEXT_RE.finditer(text):
            candidates.append(
                PIIMatch(
                    entity_type=PIIType.PASSPORT,
                    value=m.group(1),
                    start=m.start(1),
                    end=m.end(1),
                    confidence=0.95,
                    rule="passport_context",
                )
            )

        # 9. US SSN
        for m in _SSN_RE.finditer(text):
            candidates.append(
                PIIMatch(
                    entity_type=PIIType.SSN,
                    value=m.group(0),
                    start=m.start(),
                    end=m.end(),
                    confidence=0.95,
                    rule="ssn_regex",
                )
            )

        # 10. Phone numbers (AZ + International)
        for m in _PHONE_RE.finditer(text):
            val = m.group(0).strip()
            digits_only = re.sub(r"\D", "", val)
            if 9 <= len(digits_only) <= 15:
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.PHONE,
                        value=val,
                        start=m.start(),
                        end=m.start() + len(val),
                        confidence=0.92,
                        rule="phone_regex",
                    )
                )

        # 11. IPv4 addresses
        for m in _IPV4_RE.finditer(text):
            val = m.group(0)
            if is_valid_ipv4(val):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.IP_ADDR,
                        value=val,
                        start=m.start(),
                        end=m.end(),
                        confidence=0.9,
                        rule="ipv4_valid",
                    )
                )

        # 12. Labeled person names & honorifics
        for regex, rule_name in (
            (_PERSON_LABEL_RE, "person_label"),
            (_HONORIFIC_PERSON_RE, "person_honorific"),
        ):
            for m in regex.finditer(text):
                name_val = m.group(1).strip()
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.PERSON,
                        value=name_val,
                        start=m.start(1),
                        end=m.end(1),
                        confidence=0.88,
                        rule=rule_name,
                    )
                )

        # 13. Optional monetary amounts
        if self.include_amounts:
            for m in _AMOUNT_RE.finditer(text):
                candidates.append(
                    PIIMatch(
                        entity_type=PIIType.AMOUNT,
                        value=m.group(0).strip(),
                        start=m.start(),
                        end=m.end(),
                        confidence=0.85,
                        rule="amount_regex",
                    )
                )

        # Filter out VeilPDF placeholders and allowlisted terms
        filtered = [
            c
            for c in candidates
            if not VEIL_TOKEN_RE.match(c.value.strip())
            and c.value.strip().lower() not in self.never_redact
        ]

        return self._resolve_overlaps(filtered)

    @staticmethod
    def _resolve_overlaps(matches: list[PIIMatch]) -> list[PIIMatch]:
        """Keep the highest-priority (then longest) match when spans overlap."""
        ranked = sorted(
            matches,
            key=lambda m: (
                -ENTITY_PRIORITY.get(m.entity_type, 0),
                -(m.end - m.start),
                m.start,
            ),
        )
        accepted: list[PIIMatch] = []
        for candidate in ranked:
            overlaps = any(
                not (candidate.end <= existing.start or candidate.start >= existing.end)
                for existing in accepted
            )
            if not overlaps:
                accepted.append(candidate)

        accepted.sort(key=lambda m: m.start)
        return accepted
