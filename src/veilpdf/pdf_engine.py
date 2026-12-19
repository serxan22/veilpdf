"""True PDF object-level redaction, visual overlay rendering, and metadata stripping."""

from __future__ import annotations

import io
from collections import Counter
from pathlib import Path

import pdfplumber
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    ContentStream,
    NameObject,
    TextStringObject,
)
from reportlab.lib.colors import HexColor, black, white
from reportlab.pdfgen import canvas as rl_canvas

from veilpdf.detector import PIIDetector
from veilpdf.models import RedactionReport, RedactionStyle
from veilpdf.vault import TokenVault

_BADGE_BG = HexColor("#111827")


def _replace_in_text(text: str, replacements: list[tuple[str, str]]) -> tuple[str, bool]:
    """Apply ordered longest-first literal replacements to a PDF text operand."""
    changed = False
    updated = text
    for raw_val, repl in replacements:
        if raw_val in updated:
            updated = updated.replace(raw_val, repl)
            changed = True
    return updated, changed


def _scrub_page_content_stream(
    page,
    pdf_owner,
    replacements: list[tuple[str, str]],
) -> int:
    """Destructively scrub sensitive text tokens from a page's PDF content stream.

    Returns the number of PDF text-showing operations modified.
    """
    if not replacements:
        return 0

    content = ContentStream(page.get_contents(), pdf_owner)
    modified_ops = 0

    for operands, operator in content.operations:
        if operator in (b"Tj", b"'") and operands:
            raw_obj = operands[0]
            if isinstance(raw_obj, (TextStringObject, ByteStringObject)):
                original_str = (
                    raw_obj
                    if isinstance(raw_obj, str)
                    else raw_obj.decode("latin-1", errors="ignore")
                )
                new_str, changed = _replace_in_text(original_str, replacements)
                if changed:
                    operands[0] = TextStringObject(new_str)
                    modified_ops += 1

        elif operator == b'"' and len(operands) >= 3:
            raw_obj = operands[2]
            if isinstance(raw_obj, (TextStringObject, ByteStringObject)):
                original_str = (
                    raw_obj
                    if isinstance(raw_obj, str)
                    else raw_obj.decode("latin-1", errors="ignore")
                )
                new_str, changed = _replace_in_text(original_str, replacements)
                if changed:
                    operands[2] = TextStringObject(new_str)
                    modified_ops += 1

        elif operator == b"TJ" and operands and isinstance(operands[0], ArrayObject):
            arr = operands[0]
            joined = "".join(
                item if isinstance(item, str) else item.decode("latin-1", errors="ignore")
                for item in arr
                if isinstance(item, (TextStringObject, ByteStringObject))
            )
            new_joined, joined_changed = _replace_in_text(joined, replacements)
            if joined_changed:
                segment_changed = False
                for idx, item in enumerate(arr):
                    if isinstance(item, (TextStringObject, ByteStringObject)):
                        seg_str = (
                            item
                            if isinstance(item, str)
                            else item.decode("latin-1", errors="ignore")
                        )
                        new_seg, ch = _replace_in_text(seg_str, replacements)
                        if ch:
                            arr[idx] = TextStringObject(new_seg)
                            segment_changed = True
                if not segment_changed:
                    operands[0] = ArrayObject([TextStringObject(new_joined)])
                modified_ops += 1

    if modified_ops > 0:
        page.replace_contents(content)
    return modified_ops


def _find_word_boxes_for_values(
    plumber_page: pdfplumber.page.Page,
    value_to_token: dict[str, str],
) -> list[tuple[float, float, float, float, str]]:
    """Locate bounding boxes (x0, top, x1, bottom, token) for matched values on a page."""
    words = plumber_page.extract_words(keep_blank_chars=False, use_text_flow=True)
    if not words:
        return []

    boxes: list[tuple[float, float, float, float, str]] = []
    sorted_items = sorted(value_to_token.items(), key=lambda kv: -len(kv[0]))
    used_indices: set[int] = set()

    for raw_val, token in sorted_items:
        target_parts = raw_val.split()
        n = len(target_parts)
        if n == 0:
            continue

        for i in range(len(words)):
            if i in used_indices:
                continue

            if n == 1:
                w_text = words[i]["text"]
                if raw_val in w_text or w_text.strip(".,;:()[]") == raw_val:
                    w = words[i]
                    boxes.append((w["x0"], w["top"], w["x1"], w["bottom"], token))
                    used_indices.add(i)
            else:
                if i + n > len(words):
                    continue
                if any((i + k) in used_indices for k in range(n)):
                    continue
                window_text = " ".join(words[i + k]["text"] for k in range(n))
                if raw_val in window_text:
                    chunk = words[i : i + n]
                    x0 = min(w["x0"] for w in chunk)
                    top = min(w["top"] for w in chunk)
                    x1 = max(w["x1"] for w in chunk)
                    bottom = max(w["bottom"] for w in chunk)
                    boxes.append((x0, top, x1, bottom, token))
                    for k in range(n):
                        used_indices.add(i + k)

    return boxes


def _build_overlay_page(
    page_width: float,
    page_height: float,
    boxes: list[tuple[float, float, float, float, str]],
    style: RedactionStyle,
):
    """Render a transparent PDF overlay containing crisp redaction bars or token badges."""
    buf = io.BytesIO()
    c = rl_canvas.Canvas(buf, pagesize=(page_width, page_height))

    for x0, top, x1, bottom, token in boxes:
        pad_x = 2.0
        pad_y = 1.5
        rect_x = max(0.0, x0 - pad_x)
        rect_w = max(12.0, (x1 - x0) + 2 * pad_x)
        rect_h = max(8.0, (bottom - top) + 2 * pad_y)
        rect_y = max(0.0, page_height - bottom - pad_y)

        if style == RedactionStyle.BLACK:
            c.setFillColor(black)
            c.rect(rect_x, rect_y, rect_w, rect_h, stroke=0, fill=1)
        else:
            c.setFillColor(_BADGE_BG)
            c.roundRect(rect_x, rect_y, rect_w, rect_h, radius=2.0, stroke=0, fill=1)
            font_size = min(8.0, max(5.5, rect_h * 0.65))
            c.setFillColor(white)
            c.setFont("Courier-Bold", font_size)
            text_w = c.stringWidth(token, "Courier-Bold", font_size)
            if text_w + 4 > rect_w:
                c.setFillColor(_BADGE_BG)
                c.roundRect(rect_x, rect_y, text_w + 6, rect_h, radius=2.0, stroke=0, fill=1)
                c.setFillColor(white)
            c.drawString(
                rect_x + 2.5,
                rect_y + (rect_h - font_size) / 2.0 + 1.0,
                token,
            )

    c.save()
    buf.seek(0)
    return PdfReader(buf).pages[0]


def sanitize_pdf(
    input_path: str | Path,
    output_pdf_path: str | Path,
    *,
    output_text_path: str | Path | None = None,
    vault_path: str | Path | None = None,
    passphrase: str | None = None,
    style: RedactionStyle = RedactionStyle.TOKEN,
    detector: PIIDetector | None = None,
    strip_annotations: bool = True,
) -> tuple[RedactionReport, TokenVault]:
    """Sanitize a PDF locally: scrub sensitive content streams, strip metadata, save vault.

    Returns:
        Tuple of (RedactionReport, TokenVault).
    """
    in_path = Path(input_path)
    out_pdf = Path(output_pdf_path)
    det = detector or PIIDetector()
    vault = TokenVault()

    entity_counts: Counter[str] = Counter()
    total_matches = 0
    sanitized_pages_text: list[str] = []
    page_boxes: list[list[tuple[float, float, float, float, str]]] = []
    page_dims: list[tuple[float, float]] = []

    # Step 1: Extract text & geometry via pdfplumber, detect PII, populate TokenVault
    with pdfplumber.open(in_path) as plumber_pdf:
        for page in plumber_pdf.pages:
            raw_text = page.extract_text() or ""
            matches = det.detect(raw_text)
            total_matches += len(matches)

            page_val_to_token: dict[str, str] = {}
            for m in matches:
                tok = vault.register(m.entity_type, m.value)
                page_val_to_token[m.value] = tok
                entity_counts[m.entity_type.value] += 1

            sanitized_pages_text.append(vault.sanitize_text(raw_text, matches))
            boxes = _find_word_boxes_for_values(page, page_val_to_token)
            page_boxes.append(boxes)
            page_dims.append((float(page.width), float(page.height)))

    # Build longest-first stream replacements:
    # Replace sensitive strings in the original PDF content stream with spaces
    # so zero sensitive bytes remain anywhere in the underlying PDF objects.
    stream_replacements: list[tuple[str, str]] = []
    for _token, raw_val in sorted(vault.entries.items(), key=lambda kv: -len(kv[1])):
        scrub_str = " " * max(1, len(raw_val))
        stream_replacements.append((raw_val, scrub_str))
        if " " in raw_val:
            for part in raw_val.split():
                if len(part) >= 3:
                    stream_replacements.append((part, " " * len(part)))

    # Step 2: Attach pages to PdfWriter first (pypdf 7+ compatible), then scrub & overlay
    reader = PdfReader(in_path)
    writer = PdfWriter()

    orig_meta = reader.metadata or {}
    metadata_fields_stripped = sum(
        1 for v in orig_meta.values() if v is not None and str(v).strip()
    )
    annotations_stripped = 0

    for idx, page in enumerate(reader.pages):
        out_page = writer.add_page(page)
        _scrub_page_content_stream(out_page, writer, stream_replacements)

        if strip_annotations and NameObject("/Annots") in out_page:
            annots = out_page[NameObject("/Annots")]
            if isinstance(annots, ArrayObject):
                annotations_stripped += len(annots)
            del out_page[NameObject("/Annots")]

        boxes = page_boxes[idx] if idx < len(page_boxes) else []
        if boxes:
            pw, ph = page_dims[idx]
            overlay_page = _build_overlay_page(pw, ph, boxes, style)
            out_page.merge_page(overlay_page)

    # Strip /Info metadata and XMP /Metadata stream completely
    writer.add_metadata({"/Producer": ""})
    root_obj = writer.root_object
    for sensitive_key in ("/Metadata", "/OpenAction", "/PieceInfo"):
        key_obj = NameObject(sensitive_key)
        if key_obj in root_obj:
            del root_obj[key_obj]
            if sensitive_key == "/Metadata":
                metadata_fields_stripped += 1

    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    with out_pdf.open("wb") as fh:
        writer.write(fh)

    # Step 3: Optionally write safe AI prompt text & encrypted vault
    out_txt_str: str | None = None
    if output_text_path:
        out_txt = Path(output_text_path)
        out_txt.parent.mkdir(parents=True, exist_ok=True)
        out_txt.write_text("\n\n".join(sanitized_pages_text), encoding="utf-8")
        out_txt_str = str(out_txt)

    vault_str: str | None = None
    if vault_path:
        saved_vault = vault.save(vault_path, passphrase=passphrase)
        vault_str = str(saved_vault)

    # Step 4: Self-verify zero leaked sensitive values remain in output PDF text
    verified_zero_leaks = True
    verify_reader = PdfReader(out_pdf)
    extracted_after = "\n".join(p.extract_text() or "" for p in verify_reader.pages)
    for raw_val in vault.entries.values():
        if raw_val in extracted_after:
            verified_zero_leaks = False
            break

    report = RedactionReport(
        input_path=str(in_path),
        output_pdf_path=str(out_pdf),
        output_text_path=out_txt_str,
        vault_path=vault_str,
        pages_processed=len(reader.pages),
        total_matches=total_matches,
        unique_entities=vault.size,
        entity_counts=dict(entity_counts),
        metadata_fields_stripped=metadata_fields_stripped,
        annotations_stripped=annotations_stripped,
        verified_zero_leaks=verified_zero_leaks,
    )
    return report, vault
