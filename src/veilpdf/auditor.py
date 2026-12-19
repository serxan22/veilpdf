"""PDF Leak Auditor: detects fake black-box redactions, exposed PII, and metadata leaks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pdfplumber
from pypdf import PdfReader
from pypdf.generic import ArrayObject, NameObject

from veilpdf.detector import VEIL_TOKEN_RE, PIIDetector
from veilpdf.models import AuditReport, ExposedPIIFinding, FakeRedactionLeak


def _is_dark_fill(color: Any) -> bool:
    """Return True if a PDF non-stroking fill color is dark (black/charcoal)."""
    if color is None:
        return False
    if isinstance(color, (int, float)):
        return float(color) < 0.25
    if isinstance(color, (list, tuple)):
        vals = [float(c) for c in color if isinstance(c, (int, float))]
        if len(vals) == 1:
            return vals[0] < 0.25
        if len(vals) == 3:  # RGB
            luminance = 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]
            return luminance < 0.25
        if len(vals) == 4:  # CMYK (K >= 0.75 or high combined ink)
            c, m, y, k = vals
            return k >= 0.75 or (c + m + y + k) >= 2.6
    return False


def _overlap_ratio(
    word_box: tuple[float, float, float, float],
    rect_box: tuple[float, float, float, float],
) -> float:
    """Compute fraction of word_box area covered by rect_box."""
    wx0, wy0, wx1, wy1 = word_box
    rx0, ry0, rx1, ry1 = rect_box
    word_area = max(0.0, wx1 - wx0) * max(0.0, wy1 - wy0)
    if word_area <= 0.0:
        return 0.0

    ix0 = max(wx0, rx0)
    iy0 = max(wy0, ry0)
    ix1 = min(wx1, rx1)
    iy1 = min(wy1, ry1)
    inter_area = max(0.0, ix1 - ix0) * max(0.0, iy1 - iy0)
    return inter_area / word_area


def _mask_preview(value: str) -> str:
    """Return a partially masked preview so audit reports never echo full raw secrets."""
    s = value.strip()
    if len(s) <= 4:
        return "*" * len(s)
    if len(s) <= 8:
        return s[:2] + "*" * (len(s) - 3) + s[-1]
    return s[:3] + "*" * min(8, len(s) - 6) + s[-3:]


def audit_pdf(
    file_path: str | Path,
    *,
    detector: PIIDetector | None = None,
) -> AuditReport:
    """Audit a PDF for fake black-box redactions, exposed PII, and metadata leaks."""
    path = Path(file_path)
    det = detector or PIIDetector()

    fake_leaks: list[FakeRedactionLeak] = []
    exposed_pii: list[ExposedPIIFinding] = []
    warnings: list[str] = []

    # 1. Inspect metadata, XMP, and annotations via pypdf
    reader = PdfReader(path)
    raw_meta = reader.metadata or {}
    metadata_exposed: dict[str, str] = {}
    for k, v in raw_meta.items():
        if v is not None and str(v).strip():
            clean_key = str(k).lstrip("/")
            # pypdf writes empty/default Producer only if untouched; report all non-empty fields
            metadata_exposed[clean_key] = str(v).strip()

    has_xmp = NameObject("/Metadata") in reader.root_object
    annotation_count = 0
    for page in reader.pages:
        if NameObject("/Annots") in page and isinstance(page[NameObject("/Annots")], ArrayObject):
            annotation_count += len(page[NameObject("/Annots")])

    # 2. Inspect each page for fake black-box redactions and exposed PII via pdfplumber
    with pdfplumber.open(path) as pdf:
        pages_scanned = len(pdf.pages)
        for page_idx, page in enumerate(pdf.pages, start=1):
            # Collect dark filled rectangles (potential visual redaction boxes)
            dark_rects: list[tuple[float, float, float, float]] = []
            for rect in page.rects:
                if rect.get("fill") and _is_dark_fill(rect.get("non_stroking_color")):
                    w = float(rect["x1"]) - float(rect["x0"])
                    h = float(rect["bottom"]) - float(rect["top"])
                    # Ignore thin horizontal rules/borders and full-page backgrounds
                    if w >= 12.0 and h >= 6.0 and w < float(page.width) * 0.92:
                        dark_rects.append(
                            (
                                float(rect["x0"]),
                                float(rect["top"]),
                                float(rect["x1"]),
                                float(rect["bottom"]),
                            )
                        )

            words = page.extract_words(keep_blank_chars=False) or []
            if dark_rects and words:
                for word in words:
                    w_text = word["text"].strip()
                    if not w_text or VEIL_TOKEN_RE.match(w_text):
                        continue
                    w_box = (
                        float(word["x0"]),
                        float(word["top"]),
                        float(word["x1"]),
                        float(word["bottom"]),
                    )
                    for r_box in dark_rects:
                        ratio = _overlap_ratio(w_box, r_box)
                        if ratio >= 0.40:
                            fake_leaks.append(
                                FakeRedactionLeak(
                                    page=page_idx,
                                    text=_mask_preview(w_text),
                                    bbox=tuple(round(v, 1) for v in w_box),  # type: ignore[arg-type]
                                    rect_bbox=tuple(round(v, 1) for v in r_box),  # type: ignore[arg-type]
                                    overlap_ratio=round(ratio, 2),
                                )
                            )
                            break

            # Detect exposed PII in selectable page text
            page_text = page.extract_text() or ""
            for match in det.detect(page_text):
                exposed_pii.append(
                    ExposedPIIFinding(
                        page=page_idx,
                        entity_type=match.entity_type,
                        masked_preview=_mask_preview(match.value),
                        rule=match.rule,
                    )
                )

    # 3. Compute Privacy Score (0-100)
    score = 100
    if fake_leaks:
        score -= min(60, 25 + 10 * (len(fake_leaks) - 1))
        warnings.append(
            f"CRITICAL: {len(fake_leaks)} selectable text span(s) found hidden under dark boxes (fake redaction)."
        )
    if exposed_pii:
        score -= min(40, 12 * len(exposed_pii))
        warnings.append(
            f"Found {len(exposed_pii)} unredacted PII item(s) in selectable PDF text."
        )
    if metadata_exposed:
        score -= min(10, 2 * len(metadata_exposed))
        warnings.append(
            f"Document exposes {len(metadata_exposed)} metadata field(s): {', '.join(sorted(metadata_exposed))}."
        )
    if has_xmp:
        score -= 5
        warnings.append("Embedded XMP /Metadata stream is still present.")
    if annotation_count > 0:
        score -= min(10, 3 * annotation_count)
        warnings.append(f"Found {annotation_count} PDF annotation(s)/comment(s).")

    score = max(0, score)
    passed = (len(fake_leaks) == 0) and (len(exposed_pii) == 0)

    return AuditReport(
        file_path=str(path),
        pages_scanned=pages_scanned,
        privacy_score=score,
        passed=passed,
        fake_redaction_leaks=fake_leaks,
        exposed_pii=exposed_pii,
        metadata_exposed=metadata_exposed,
        has_xmp_metadata=has_xmp,
        annotation_count=annotation_count,
        warnings=warnings,
    )
