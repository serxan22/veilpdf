/**
 * 100% Client-Side PDF Engine:
 * - Extracts text & coordinates via pdfjs-dist (bundled worker, 0 external CDN calls)
 * - Generates truly redacted, zero-leak flattened PDFs via Canvas + pdf-lib (strips all metadata)
 * - Audits any PDF for fake black-box redactions, exposed PII, and metadata leaks
 * - Creates instant in-browser demo contracts & fake-redaction trap PDFs
 */

import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { PDFDocument, StandardFonts, rgb } from "pdf-lib";

import {
  type DetectorOptions,
  type PIIMatch,
  type PIIType,
  VEIL_TOKEN_RE,
  detectPII,
  maskPreview,
} from "./detector";
import { TokenVault } from "./vault";

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

export type RedactionStyle = "token" | "black";

export interface DetectedEntityItem {
  id: string;
  token: string;
  entityType: PIIType;
  value: string;
  occurrences: number;
  enabled: boolean;
}

export interface ParsedPdfState {
  fileName: string;
  rawBytes: Uint8Array;
  pageCount: number;
  pageTexts: string[];
  metadataExposed: Record<string, string>;
}

export interface FakeRedactionLeak {
  page: number;
  textPreview: string;
  overlapPct: number;
}

export interface ExposedPIIItem {
  page: number;
  entityType: PIIType;
  preview: string;
  rule: string;
}

export interface BrowserAuditReport {
  fileName: string;
  pagesScanned: number;
  privacyScore: number;
  passed: boolean;
  fakeLeaks: FakeRedactionLeak[];
  exposedPII: ExposedPIIItem[];
  metadataExposed: Record<string, string>;
  warnings: string[];
}

interface TextBox {
  str: string;
  x0: number;
  y0: number; // PDF bottom-up coords
  x1: number;
  y1: number;
}

async function extractMetadata(bytes: Uint8Array): Promise<Record<string, string>> {
  const meta: Record<string, string> = {};
  try {
    const doc = await PDFDocument.load(bytes, { ignoreEncryption: true });
    const fields: [string, string | undefined][] = [
      ["Title", doc.getTitle()],
      ["Author", doc.getAuthor()],
      ["Subject", doc.getSubject()],
      ["Creator", doc.getCreator()],
      ["Producer", doc.getProducer()],
      ["Keywords", doc.getKeywords()],
    ];
    for (const [k, v] of fields) {
      if (v && v.trim().length > 0) {
        meta[k] = v.trim();
      }
    }
  } catch {
    // Ignore malformed metadata headers
  }
  return meta;
}

export async function parsePdfFile(fileName: string, bytes: Uint8Array): Promise<ParsedPdfState> {
  const copy = bytes.slice();
  const loadingTask = pdfjsLib.getDocument({ data: copy });
  const pdf = await loadingTask.promise;
  const pageTexts: string[] = [];

  for (let i = 1; i <= pdf.numPages; i++) {
    const page = await pdf.getPage(i);
    const content = await page.getTextContent();
    let lastY: number | null = null;
    const lines: string[] = [];
    let currentLine = "";

    for (const item of content.items) {
      if (!("str" in item)) continue;
      const y = Math.round(item.transform[5]);
      if (lastY !== null && Math.abs(y - lastY) > 4) {
        lines.push(currentLine.trimEnd());
        currentLine = item.str;
      } else {
        currentLine += (currentLine && item.str && !currentLine.endsWith(" ") && !item.str.startsWith(" ") ? " " : "") + item.str;
      }
      lastY = y;
    }
    if (currentLine) lines.push(currentLine.trimEnd());
    pageTexts.push(lines.join("\n"));
  }

  const metadataExposed = await extractMetadata(bytes);
  return {
    fileName,
    rawBytes: bytes,
    pageCount: pdf.numPages,
    pageTexts,
    metadataExposed,
  };
}

export function analyzeParsedPdf(
  parsed: ParsedPdfState,
  options: DetectorOptions
): {
  entities: DetectedEntityItem[];
  sanitizedText: string;
  vault: TokenVault;
  matchesByPage: PIIMatch[][];
} {
  const vault = new TokenVault();
  const counts = new Map<string, number>();
  const metaByToken = new Map<string, { entityType: PIIType; value: string }>();
  const matchesByPage: PIIMatch[][] = [];
  const sanitizedPages: string[] = [];

  for (const text of parsed.pageTexts) {
    const matches = detectPII(text, options);
    matchesByPage.push(matches);
    for (const m of matches) {
      const tok = vault.register(m.entityType, m.value);
      counts.set(tok, (counts.get(tok) ?? 0) + 1);
      if (!metaByToken.has(tok)) {
        metaByToken.set(tok, { entityType: m.entityType, value: m.value.trim() });
      }
    }
    sanitizedPages.push(vault.sanitizeText(text, matches));
  }

  const entities: DetectedEntityItem[] = Array.from(metaByToken.entries()).map(
    ([token, info]) => ({
      id: token,
      token,
      entityType: info.entityType,
      value: info.value,
      occurrences: counts.get(token) ?? 1,
      enabled: true,
    })
  );

  return {
    entities,
    sanitizedText: sanitizedPages.join("\n\n"),
    vault,
    matchesByPage,
  };
}

/**
 * Generates a 100% zero-leak redacted PDF by rendering pages to high-DPI canvas,
 * painting opaque redaction bars/pills over matched coordinates, and rebuilding
 * a clean metadata-free PDF via pdf-lib (zero selectable underlying PII bytes).
 */
export async function exportRedactedPdf(
  parsed: ParsedPdfState,
  activeEntities: DetectedEntityItem[],
  style: RedactionStyle
): Promise<Uint8Array> {
  const enabledList = activeEntities.filter((e) => e.enabled);
  const loadingTask = pdfjsLib.getDocument({ data: parsed.rawBytes.slice() });
  const pdf = await loadingTask.promise;
  const outDoc = await PDFDocument.create();

  // Explicitly clear all metadata fields
  outDoc.setTitle("");
  outDoc.setAuthor("");
  outDoc.setSubject("");
  outDoc.setCreator("");
  outDoc.setProducer("");
  outDoc.setKeywords([]);

  const scale = 2.0;

  for (let pageNum = 1; pageNum <= pdf.numPages; pageNum++) {
    const page = await pdf.getPage(pageNum);
    const viewport = page.getViewport({ scale });
    const canvas = document.createElement("canvas");
    canvas.width = Math.ceil(viewport.width);
    canvas.height = Math.ceil(viewport.height);
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("Canvas 2D context unavailable.");

    await page.render({ canvasContext: ctx, viewport }).promise;

    // Locate text items overlapping any enabled sensitive value
    const content = await page.getTextContent();
    for (const item of content.items) {
      if (!("str" in item) || !item.str.trim()) continue;
      const itemStr = item.str;

      for (const ent of enabledList) {
        const parts = ent.value.split(/\s+/).filter((p) => p.length >= 3);
        const directHit = itemStr.includes(ent.value);
        const partialHit =
          !directHit &&
          parts.length > 0 &&
          parts.some((part) => itemStr.includes(part));

        if (!directHit && !partialHit) continue;

        const tx = pdfjsLib.Util.transform(viewport.transform, item.transform);
        const fontHeight = Math.max(10, Math.hypot(tx[2], tx[3]));
        const totalWidth = Math.max(20, (item.width || itemStr.length * 6) * scale);

        let rx = tx[4];
        let rw = totalWidth;

        // If the sensitive value is a substring of a longer line item, slice the box proportionally
        if (directHit && itemStr.length > ent.value.length) {
          const idx = itemStr.indexOf(ent.value);
          rx = tx[4] + (idx / itemStr.length) * totalWidth;
          rw = (ent.value.length / itemStr.length) * totalWidth;
        } else if (partialHit) {
          const matchedPart = parts.find((p) => itemStr.includes(p))!;
          const idx = itemStr.indexOf(matchedPart);
          rx = tx[4] + (idx / itemStr.length) * totalWidth;
          rw = (matchedPart.length / itemStr.length) * totalWidth;
        }

        const padX = 4;
        const padY = 3;
        const boxX = Math.max(0, rx - padX);
        const boxY = Math.max(0, tx[5] - fontHeight - padY + 2);
        const boxW = rw + padX * 2;
        const boxH = fontHeight + padY * 2;

        if (style === "black") {
          ctx.fillStyle = "#000000";
          ctx.fillRect(boxX, boxY, boxW, boxH);
        } else {
          ctx.font = `600 ${Math.max(11, Math.min(15, fontHeight * 0.68))}px "JetBrains Mono", monospace`;
          const labelW = ctx.measureText(ent.token).width + 12;
          const pillW = Math.max(boxW, labelW);
          ctx.fillStyle = "#111827";
          ctx.beginPath();
          ctx.roundRect(boxX, boxY, pillW, boxH, 4);
          ctx.fill();

          ctx.fillStyle = "#38bdf8";
          ctx.textBaseline = "middle";
          ctx.fillText(ent.token, boxX + 6, boxY + boxH / 2 + 0.5);
        }
        break;
      }
    }

    const pngDataUrl = canvas.toDataURL("image/png");
    const pngBytes = Uint8Array.from(atob(pngDataUrl.split(",")[1]), (c) => c.charCodeAt(0));
    const embeddedPng = await outDoc.embedPng(pngBytes);

    const baseViewport = page.getViewport({ scale: 1.0 });
    const outPage = outDoc.addPage([baseViewport.width, baseViewport.height]);
    outPage.drawImage(embeddedPng, {
      x: 0,
      y: 0,
      width: baseViewport.width,
      height: baseViewport.height,
    });
  }

  return outDoc.save();
}

function overlapRatio(a: TextBox, b: { x0: number; y0: number; x1: number; y1: number }): number {
  const areaA = Math.max(0, a.x1 - a.x0) * Math.max(0, a.y1 - a.y0);
  if (areaA <= 0) return 0;
  const ix0 = Math.max(a.x0, b.x0);
  const iy0 = Math.max(a.y0, b.y0);
  const ix1 = Math.min(a.x1, b.x1);
  const iy1 = Math.min(a.y1, b.y1);
  const inter = Math.max(0, ix1 - ix0) * Math.max(0, iy1 - iy0);
  return inter / areaA;
}

/** Audits any PDF in-browser for fake black-box redactions, exposed PII, and metadata. */
export async function auditPdfInBrowser(
  fileName: string,
  bytes: Uint8Array
): Promise<BrowserAuditReport> {
  const metadataExposed = await extractMetadata(bytes);
  const loadingTask = pdfjsLib.getDocument({ data: bytes.slice() });
  const pdf = await loadingTask.promise;

  const fakeLeaks: FakeRedactionLeak[] = [];
  const exposedPII: ExposedPIIItem[] = [];
  const warnings: string[] = [];

  for (let pageNum = 1; pageNum <= pdf.numPages; pageNum++) {
    const page = await pdf.getPage(pageNum);
    const viewport = page.getViewport({ scale: 1.0 });

    // 1. Scan operator list for dark filled rectangles
    const opList = await page.getOperatorList();
    const darkRects: { x0: number; y0: number; x1: number; y1: number }[] = [];
    let currentIsDark = true;
    const pendingRects: { x0: number; y0: number; x1: number; y1: number }[] = [];

    for (let i = 0; i < opList.fnArray.length; i++) {
      const fn = opList.fnArray[i];
      const args = opList.argsArray[i];

      if (fn === pdfjsLib.OPS.setFillRGBColor && args.length >= 3) {
        const [r, g, b] = args.map((v: number) => (v > 1 ? v / 255 : v));
        currentIsDark = 0.2126 * r + 0.7152 * g + 0.0722 * b < 0.25;
      } else if (fn === pdfjsLib.OPS.setFillGray && args.length >= 1) {
        currentIsDark = Number(args[0]) < 0.25;
      } else if (fn === pdfjsLib.OPS.setFillCMYKColor && args.length >= 4) {
        const [c, m, y, k] = args.map(Number);
        currentIsDark = k >= 0.75 || c + m + y + k >= 2.6;
      } else if (fn === pdfjsLib.OPS.constructPath && args.length >= 2) {
        const ops = args[0] as number[];
        const coords = args[1] as number[];
        let cIdx = 0;
        for (const op of ops) {
          if (op === pdfjsLib.OPS.rectangle) {
            const rx = coords[cIdx];
            const ry = coords[cIdx + 1];
            const rw = coords[cIdx + 2];
            const rh = coords[cIdx + 3];
            cIdx += 4;
            const x0 = Math.min(rx, rx + rw);
            const y0 = Math.min(ry, ry + rh);
            const x1 = Math.max(rx, rx + rw);
            const y1 = Math.max(ry, ry + rh);
            if (x1 - x0 >= 12 && y1 - y0 >= 6 && x1 - x0 < viewport.width * 0.92) {
              pendingRects.push({ x0, y0, x1, y1 });
            }
          } else if (op === pdfjsLib.OPS.moveTo || op === pdfjsLib.OPS.lineTo) {
            cIdx += 2;
          } else if (op === pdfjsLib.OPS.curveTo) {
            cIdx += 6;
          } else if (op === pdfjsLib.OPS.curveTo2 || op === pdfjsLib.OPS.curveTo3) {
            cIdx += 4;
          }
        }
      } else if (
        fn === pdfjsLib.OPS.fill ||
        fn === pdfjsLib.OPS.eoFill ||
        fn === pdfjsLib.OPS.fillStroke
      ) {
        if (currentIsDark && pendingRects.length > 0) {
          darkRects.push(...pendingRects);
        }
        pendingRects.length = 0;
      } else if (fn === pdfjsLib.OPS.stroke || fn === pdfjsLib.OPS.endPath) {
        pendingRects.length = 0;
      }
    }

    // 2. Compare selectable text boxes against dark rectangles
    const content = await page.getTextContent();
    const pageTextParts: string[] = [];

    for (const item of content.items) {
      if (!("str" in item)) continue;
      const str = item.str.trim();
      if (!str) continue;
      pageTextParts.push(str);

      if (darkRects.length > 0 && !VEIL_TOKEN_RE.test(str)) {
        const h = Math.max(8, Math.hypot(item.transform[2], item.transform[3]));
        const w = Math.max(6, item.width || str.length * 5);
        const tbox: TextBox = {
          str,
          x0: item.transform[4],
          y0: item.transform[5],
          x1: item.transform[4] + w,
          y1: item.transform[5] + h,
        };
        for (const rect of darkRects) {
          const ratio = overlapRatio(tbox, rect);
          if (ratio >= 0.35) {
            fakeLeaks.push({
              page: pageNum,
              textPreview: maskPreview(str),
              overlapPct: Math.round(ratio * 100),
            });
            break;
          }
        }
      }
    }

    // 3. Scan selectable text for exposed PII
    const matches = detectPII(pageTextParts.join("\n"));
    for (const m of matches) {
      exposedPII.push({
        page: pageNum,
        entityType: m.entityType,
        preview: maskPreview(m.value),
        rule: m.rule,
      });
    }
  }

  let score = 100;
  if (fakeLeaks.length > 0) {
    score -= Math.min(60, 25 + 10 * (fakeLeaks.length - 1));
    warnings.push(
      `CRITICAL: ${fakeLeaks.length} selectable text span(s) hidden underneath black boxes (fake redaction).`
    );
  }
  if (exposedPII.length > 0) {
    score -= Math.min(40, 12 * exposedPII.length);
    warnings.push(`Found ${exposedPII.length} unredacted PII item(s) in selectable text.`);
  }
  const metaKeys = Object.keys(metadataExposed);
  if (metaKeys.length > 0) {
    score -= Math.min(10, 2 * metaKeys.length);
    warnings.push(`Document exposes ${metaKeys.length} metadata field(s): ${metaKeys.join(", ")}.`);
  }

  score = Math.max(0, score);
  const passed = fakeLeaks.length === 0 && exposedPII.length === 0;

  return {
    fileName,
    pagesScanned: pdf.numPages,
    privacyScore: score,
    passed,
    fakeLeaks,
    exposedPII,
    metadataExposed,
    warnings,
  };
}

const DEMO_LINES = [
  "CONFIDENTIAL SERVICE AGREEMENT #2026-09",
  "Client: Leyla Huseynova",
  "FIN: 5K9M2LP",
  "VOEN: 1402345671",
  "Email: leyla.huseynova@example.az",
  "Phone: +994 50 555 12 34",
  "IBAN: AZ21NABZ00000000137010001944",
  "Fee: 4500 AZN payable within 10 business days.",
  "Governing Law: Republic of Azerbaijan. Arbitration in Baku.",
];

/** Generates a synthetic contract PDF in-browser for 1-click testing. */
export async function createDemoContractPdf(withFakeRedaction = false): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.setTitle("Confidential Service Agreement 2026");
  doc.setAuthor("Internal Legal Dept");
  doc.setSubject("Client Onboarding");

  const page = doc.addPage([595, 842]);
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const bold = await doc.embedFont(StandardFonts.HelveticaBold);

  let y = 780;
  DEMO_LINES.forEach((line, idx) => {
    page.drawText(line, {
      x: 52,
      y,
      size: idx === 0 ? 14 : 11,
      font: idx === 0 ? bold : font,
      color: rgb(0.08, 0.08, 0.08),
    });
    if (withFakeRedaction && line.startsWith("IBAN:")) {
      // Textbook fake redaction: draws black rectangle over selectable IBAN text!
      page.drawRectangle({
        x: 84,
        y: y - 3,
        width: 215,
        height: 15,
        color: rgb(0, 0, 0),
      });
    }
    y -= idx === 0 ? 34 : 24;
  });

  return doc.save();
}
