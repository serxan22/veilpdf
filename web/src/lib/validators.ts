/** Mathematical & format validators mirroring VeilPDF Python core. */

const IBAN_LENGTHS: Record<string, number> = {
  AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BY: 28, BE: 16, BA: 20, BR: 29,
  BG: 22, CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28, EE: 20, FO: 18,
  FI: 18, FR: 27, GE: 22, DE: 22, GI: 23, GR: 27, GL: 18, GT: 28, HU: 28,
  IS: 26, IQ: 23, IE: 22, IL: 23, IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30,
  LV: 21, LB: 28, LI: 21, LT: 20, LU: 20, MK: 19, MT: 31, MR: 27, MU: 30,
  MC: 27, MD: 24, ME: 22, NL: 18, NO: 15, PK: 24, PS: 29, PL: 28, PT: 25,
  QA: 29, RO: 24, LC: 32, SM: 27, ST: 25, SA: 24, RS: 22, SC: 31, SK: 24,
  SI: 19, ES: 24, SE: 24, CH: 21, TL: 23, TN: 24, TR: 26, UA: 29, AE: 23,
  GB: 22, VA: 22, VG: 24,
};

const AZ_FIN_RE = /^[0-9ABCDEFGHJKLMNPQRSTUVWXYZ]{7}$/;

export function normalizeAlnum(raw: string): string {
  return raw.replace(/[\s-]/g, "").toUpperCase();
}

export function isValidIban(raw: string): boolean {
  const cleaned = normalizeAlnum(raw);
  if (cleaned.length < 15 || cleaned.length > 34) return false;
  const country = cleaned.slice(0, 2);
  if (!/^[A-Z]{2}$/.test(country) || !/^\d{2}$/.test(cleaned.slice(2, 4))) {
    return false;
  }
  const expected = IBAN_LENGTHS[country];
  if (expected !== undefined && cleaned.length !== expected) return false;
  if (!/^[A-Z0-9]+$/.test(cleaned)) return false;

  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const digits = code >= 65 && code <= 90 ? String(code - 55) : ch;
    for (const d of digits) {
      remainder = (remainder * 10 + Number(d)) % 97;
    }
  }
  return remainder === 1;
}

export function isValidLuhn(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (new Set(digits).size === 1) return false;

  let total = 0;
  for (let i = 0; i < digits.length; i++) {
    let n = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    total += n;
  }
  return total % 10 === 0;
}

export function isValidAzFin(raw: string): boolean {
  const cleaned = raw.trim().toUpperCase();
  if (!AZ_FIN_RE.test(cleaned)) return false;
  return /\d/.test(cleaned) && /[A-Z]/.test(cleaned);
}

export function isValidAzVoen(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, "");
  return /^\d{10}$/.test(digits) && (digits.endsWith("1") || digits.endsWith("2"));
}

export function isValidIpv4(raw: string): boolean {
  const parts = raw.trim().split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}
