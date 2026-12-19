/**
 * Reversible TokenVault with Web Crypto AES-256-GCM encryption.
 * 100% wire-compatible with VeilPDF Python CLI `.veil` vault files.
 */

import type { PIIMatch, PIIType } from "./detector";

const VAULT_FORMAT_VERSION = 1;
const PBKDF2_ITERATIONS = 480_000;
const AAD = new TextEncoder().encode("veilpdf-v1");
const TOKEN_FINDER_RE = /\[([A-Z_]+_\d+)\]/g;

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export class TokenVault {
  private valueToToken = new Map<string, string>();
  private tokenToValue = new Map<string, string>();
  private counters = new Map<string, number>();

  register(entityType: PIIType, rawValue: string): string {
    const key = rawValue.trim();
    const existing = this.valueToToken.get(key);
    if (existing) return existing;

    const nextCount = (this.counters.get(entityType) ?? 0) + 1;
    this.counters.set(entityType, nextCount);
    const token = `[${entityType}_${nextCount}]`;
    this.valueToToken.set(key, token);
    this.tokenToValue.set(token, key);
    return token;
  }

  sanitizeText(text: string, matches: PIIMatch[]): string {
    if (!matches.length) return text;
    const sorted = [...matches].sort((a, b) => a.start - b.start);
    const parts: string[] = [];
    let cursor = 0;
    for (const m of sorted) {
      if (m.start < cursor) continue;
      parts.push(text.slice(cursor, m.start));
      parts.push(this.register(m.entityType, m.value));
      cursor = m.end;
    }
    parts.push(text.slice(cursor));
    return parts.join("");
  }

  restoreText(text: string): { restored: string; count: number } {
    let count = 0;
    const restored = text.replace(TOKEN_FINDER_RE, (fullToken) => {
      const original = this.tokenToValue.get(fullToken);
      if (original !== undefined) {
        count += 1;
        return original;
      }
      return fullToken;
    });
    return { restored, count };
  }

  get entries(): Record<string, string> {
    return Object.fromEntries(this.tokenToValue.entries());
  }

  get size(): number {
    return this.tokenToValue.size;
  }

  async exportJson(passphrase?: string): Promise<string> {
    const tokenToValue = this.entries;
    if (passphrase && passphrase.trim().length > 0) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveKey(passphrase, salt);
      const plaintext = new TextEncoder().encode(
        JSON.stringify({ version: VAULT_FORMAT_VERSION, token_to_value: tokenToValue }, null, 2)
      );
      const ciphertextBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce as BufferSource, additionalData: AAD },
        key,
        plaintext
      );
      return JSON.stringify(
        {
          version: VAULT_FORMAT_VERSION,
          encrypted: true,
          kdf: "PBKDF2-HMAC-SHA256",
          iterations: PBKDF2_ITERATIONS,
          cipher: "AES-256-GCM",
          salt_b64: toBase64(salt),
          nonce_b64: toBase64(nonce),
          ciphertext_b64: toBase64(new Uint8Array(ciphertextBuf)),
        },
        null,
        2
      );
    }

    return JSON.stringify(
      {
        version: VAULT_FORMAT_VERSION,
        encrypted: false,
        token_to_value: tokenToValue,
      },
      null,
      2
    );
  }

  static async importJson(jsonText: string, passphrase?: string): Promise<TokenVault> {
    const data = JSON.parse(jsonText) as Record<string, unknown>;
    let mapping: Record<string, string>;

    if (data.encrypted) {
      if (!passphrase) {
        throw new Error("This vault is encrypted. Enter your passphrase to unlock it.");
      }
      const salt = fromBase64(String(data.salt_b64));
      const nonce = fromBase64(String(data.nonce_b64));
      const ciphertext = fromBase64(String(data.ciphertext_b64));
      const key = await deriveKey(passphrase, salt);
      try {
        const plainBuf = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: nonce as BufferSource, additionalData: AAD },
          key,
          ciphertext as BufferSource
        );
        const inner = JSON.parse(new TextDecoder().decode(plainBuf)) as {
          token_to_value: Record<string, string>;
        };
        mapping = inner.token_to_value;
      } catch {
        throw new Error("Invalid passphrase or corrupted .veil vault file.");
      }
    } else {
      mapping = (data.token_to_value as Record<string, string>) ?? {};
    }

    const vault = new TokenVault();
    for (const [token, original] of Object.entries(mapping)) {
      vault.tokenToValue.set(token, original);
      vault.valueToToken.set(original, token);
      const m = /^\[([A-Z_]+)_(\d+)\]$/.exec(token);
      if (m) {
        const prefix = m[1];
        const num = Number(m[2]);
        vault.counters.set(prefix, Math.max(vault.counters.get(prefix) ?? 0, num));
      }
    }
    return vault;
  }
}
