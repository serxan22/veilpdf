/** 100% offline hybrid PII detector for browser execution. */

import {
  isValidAzFin,
  isValidAzVoen,
  isValidIban,
  isValidIpv4,
  isValidLuhn,
} from "./validators";

export type PIIType =
  | "IBAN"
  | "CARD"
  | "EMAIL"
  | "PHONE"
  | "AZ_FIN"
  | "AZ_VOEN"
  | "SSN"
  | "PASSPORT"
  | "IP_ADDR"
  | "PERSON"
  | "AMOUNT"
  | "CUSTOM";

export interface PIIMatch {
  entityType: PIIType;
  value: string;
  start: number;
  end: number;
  rule: string;
}

export interface DetectorOptions {
  includeAmounts?: boolean;
  alwaysRedact?: string[];
  neverRedact?: string[];
}

export const VEIL_TOKEN_RE = /^\[[A-Z_]+_\d+\]$/;

const ENTITY_PRIORITY: Record<PIIType, number> = {
  CUSTOM: 100,
  IBAN: 95,
  CARD: 90,
  EMAIL: 88,
  AZ_FIN: 85,
  AZ_VOEN: 84,
  SSN: 82,
  PASSPORT: 80,
  PHONE: 75,
  IP_ADDR: 70,
  PERSON: 65,
  AMOUNT: 50,
};

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IBAN_CANDIDATE_RE = /\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]){11,30}\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d{4}[\s-]?){3}\d{3,4}\b|\b\d{13,19}\b/g;
const SSN_RE = /\b(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/g;
const PHONE_RE =
  /(?<!\w)(?:\+994[\s-]?(?:\(?\d{2}\)?[\s-]?)?\d{3}[\s-]?\d{2}[\s-]?\d{2}|0(?:10|12|50|51|55|70|77|99)[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}|\+[1-9]\d{0,2}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{2,4}(?:[\s-]?\d{2,4})?)(?=\s|$|[,;.)\]])/g;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

const AZ_FIN_CONTEXT_RE =
  /(?:\bF[Iİ]N\b|\bF\.?[Iİ]\.?N\.?\b|Personal\s+ID|Şəxsiyyət\s+F[Iİ]N)[\s:;#-]{1,6}([0-9A-Za-z]{7})\b/gi;
const AZ_VOEN_CONTEXT_RE =
  /(?:\bV[OÖ]EN\b|\bTax\s+ID\b|\bTIN\b)[\s:;#-]{1,6}(\d{10})\b/gi;
const PASSPORT_CONTEXT_RE =
  /(?:\bPassport(?:\s+No\.?|\s+Number)?\b|\bPasport(?:\s+№)?\b|\bŞ\/V\b)[\s:;#-]{1,6}([A-Z]{1,3}\d{6,9})\b/gi;

const NAME_WORD = "[A-ZƏĞŞÇÖÜİ][a-zəğşçöüı'-]{1,24}";
const PERSON_LABEL_RE = new RegExp(
  `(?:Name|Full\\s+Name|Client|Customer|Employee|Contractor|Signatory|Director|Representative|Ad[,\\s]+Soyad|Ad\\s+və\\s+soyad|Müştəri|İcraçı|Sifarişçi|Direktor|Rəhbər|Əməkdaş|Tərəf)[\\s:;-]{1,4}(${NAME_WORD}(?:\\s+${NAME_WORD}){1,2})`,
  "g"
);
const HONORIFIC_PERSON_RE = new RegExp(
  `\\b(?:Mr\\.|Mrs\\.|Ms\\.|Dr\\.|Prof\\.)\\s+(${NAME_WORD}(?:\\s+${NAME_WORD}){1,2})`,
  "g"
);

const NUM_PART = "(?:\\d{1,3}(?:[,\\s]\\d{3})+|\\d+)(?:\\.\\d{1,2})?";
const AMOUNT_RE = new RegExp(
  `(?:(?:\\$|€|£|₼)\\s?${NUM_PART}|\\b${NUM_PART}\\s?(?:USD|EUR|GBP|AZN|TRY|MANAT|manat)\\b)`,
  "g"
);

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function maskPreview(value: string): string {
  const s = value.trim();
  if (s.length <= 4) return "*".repeat(s.length);
  if (s.length <= 8) return s.slice(0, 2) + "*".repeat(s.length - 3) + s.slice(-1);
  return s.slice(0, 3) + "*".repeat(Math.min(8, s.length - 6)) + s.slice(-3);
}

export function detectPII(text: string, options: DetectorOptions = {}): PIIMatch[] {
  if (!text) return [];

  const candidates: PIIMatch[] = [];
  const alwaysRedact = (options.alwaysRedact ?? []).map((s) => s.trim()).filter(Boolean);
  const neverRedact = new Set(
    (options.neverRedact ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean)
  );

  for (const literal of alwaysRedact) {
    const re = new RegExp(escapeRegExp(literal), "gi");
    for (const m of text.matchAll(re)) {
      if (m.index !== undefined) {
        candidates.push({
          entityType: "CUSTOM",
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
          rule: "always_redact",
        });
      }
    }
  }

  for (const m of text.matchAll(IBAN_CANDIDATE_RE)) {
    const val = m[0].trim();
    if (m.index !== undefined && isValidIban(val)) {
      candidates.push({
        entityType: "IBAN",
        value: val,
        start: m.index,
        end: m.index + val.length,
        rule: "iban_mod97",
      });
    }
  }

  for (const m of text.matchAll(CARD_CANDIDATE_RE)) {
    if (m.index !== undefined && isValidLuhn(m[0])) {
      candidates.push({
        entityType: "CARD",
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        rule: "card_luhn",
      });
    }
  }

  for (const m of text.matchAll(EMAIL_RE)) {
    if (m.index !== undefined) {
      candidates.push({
        entityType: "EMAIL",
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        rule: "email_regex",
      });
    }
  }

  for (const m of text.matchAll(AZ_FIN_CONTEXT_RE)) {
    const fin = m[1];
    if (m.index !== undefined && fin && isValidAzFin(fin)) {
      const offset = m[0].lastIndexOf(fin);
      const start = m.index + offset;
      candidates.push({
        entityType: "AZ_FIN",
        value: fin,
        start,
        end: start + fin.length,
        rule: "az_fin_context",
      });
    }
  }

  for (const m of text.matchAll(AZ_VOEN_CONTEXT_RE)) {
    const voen = m[1];
    if (m.index !== undefined && voen && isValidAzVoen(voen)) {
      const offset = m[0].lastIndexOf(voen);
      const start = m.index + offset;
      candidates.push({
        entityType: "AZ_VOEN",
        value: voen,
        start,
        end: start + voen.length,
        rule: "az_voen_context",
      });
    }
  }

  for (const m of text.matchAll(PASSPORT_CONTEXT_RE)) {
    const val = m[1];
    if (m.index !== undefined && val) {
      const offset = m[0].lastIndexOf(val);
      const start = m.index + offset;
      candidates.push({
        entityType: "PASSPORT",
        value: val,
        start,
        end: start + val.length,
        rule: "passport_context",
      });
    }
  }

  for (const m of text.matchAll(SSN_RE)) {
    if (m.index !== undefined) {
      candidates.push({
        entityType: "SSN",
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        rule: "ssn_regex",
      });
    }
  }

  for (const m of text.matchAll(PHONE_RE)) {
    const val = m[0].trim();
    const digits = val.replace(/\D/g, "");
    if (m.index !== undefined && digits.length >= 9 && digits.length <= 15) {
      candidates.push({
        entityType: "PHONE",
        value: val,
        start: m.index,
        end: m.index + val.length,
        rule: "phone_regex",
      });
    }
  }

  for (const m of text.matchAll(IPV4_RE)) {
    if (m.index !== undefined && isValidIpv4(m[0])) {
      candidates.push({
        entityType: "IP_ADDR",
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        rule: "ipv4_valid",
      });
    }
  }

  for (const [re, rule] of [
    [PERSON_LABEL_RE, "person_label"],
    [HONORIFIC_PERSON_RE, "person_honorific"],
  ] as const) {
    for (const m of text.matchAll(re)) {
      const nameVal = m[1]?.trim();
      if (m.index !== undefined && nameVal) {
        const offset = m[0].lastIndexOf(nameVal);
        const start = m.index + offset;
        candidates.push({
          entityType: "PERSON",
          value: nameVal,
          start,
          end: start + nameVal.length,
          rule,
        });
      }
    }
  }

  if (options.includeAmounts) {
    for (const m of text.matchAll(AMOUNT_RE)) {
      const val = m[0].trim();
      if (m.index !== undefined) {
        candidates.push({
          entityType: "AMOUNT",
          value: val,
          start: m.index,
          end: m.index + val.length,
          rule: "amount_regex",
        });
      }
    }
  }

  const filtered = candidates.filter(
    (c) => !VEIL_TOKEN_RE.test(c.value.trim()) && !neverRedact.has(c.value.trim().toLowerCase())
  );

  // Resolve overlaps: higher priority, then longer span
  filtered.sort((a, b) => {
    const pDiff = (ENTITY_PRIORITY[b.entityType] ?? 0) - (ENTITY_PRIORITY[a.entityType] ?? 0);
    if (pDiff !== 0) return pDiff;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: PIIMatch[] = [];
  for (const cand of filtered) {
    const overlaps = accepted.some((ex) => !(cand.end <= ex.start || cand.start >= ex.end));
    if (!overlaps) accepted.push(cand);
  }
  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}
