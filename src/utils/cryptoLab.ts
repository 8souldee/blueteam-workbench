/**
 * Client-side CyberChef & Forensics Decoder Engine
 * 100% browser-native, zero external API calls.
 */

export interface XorCandidate {
  keyHex: string;
  keyDec: number;
  score: number;
  output: string;
}

export function decodeBase64(input: string, utf16le = false): string {
  const cleaned = input.trim().replace(/\s+/g, '');
  if (!cleaned) return '';
  try {
    const bin = atob(cleaned);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    if (utf16le) {
      return new TextDecoder('utf-16le', { fatal: false }).decode(bytes);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return '[Error] Invalid Base64 input — check padding (=) or remove non-Base64 characters.';
  }
}

export function encodeBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function parseHexBytes(input: string): Uint8Array | null {
  const cleaned = input
    .replace(/0x/gi, '')
    .replace(/[\[\]{},;:\\x]/g, ' ')
    .replace(/[^0-9a-fA-F]/g, '');
  if (!cleaned || cleaned.length % 2 !== 0) return null;
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    out[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
  }
  return out;
}

export function decodeHex(input: string): string {
  const bytes = parseHexBytes(input);
  if (!bytes) {
    return '[Error] Invalid Hex string — provide even-length hex pairs (e.g. 73 79 6E 63 or 0x73, 0x79).';
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export function encodeHex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  return Array.from(bytes)
    .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
    .join(' ');
}

function printableScore(text: string): number {
  let score = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) score += 3;
    else if (c >= 48 && c <= 57) score += 2;
    else if (c === 46 || c === 45 || c === 47 || c === 58 || c === 32) score += 2.2;
    else if (c >= 32 && c <= 126) score += 0.5;
    else score -= 6;
  }
  if (/https?:\/\/|\.example|\.com|\.net|\.org|\.io|api|sync|edge|beacon/i.test(text)) {
    score += 18;
  }
  return score;
}

export function xorDecode(input: string, keyRaw: string): string {
  const bytes = parseHexBytes(input) ?? new TextEncoder().encode(input);
  if (!bytes.length) return '';

  const keyClean = keyRaw.trim();
  if (!keyClean) return '[Error] Enter a hex key (e.g. 0x5A) or text key, or run Brute-Force.';

  let keyBytes: Uint8Array;
  if (/^0x[0-9a-fA-F]+$/.test(keyClean) || /^[0-9a-fA-F]{2}$/.test(keyClean)) {
    const parsed = parseHexBytes(keyClean);
    keyBytes = parsed ?? new Uint8Array([0x5a]);
  } else {
    keyBytes = new TextEncoder().encode(keyClean);
  }

  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[i] ^ keyBytes[i % keyBytes.length];
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(out);
}

export function xorBruteForce(input: string, topN = 8): XorCandidate[] {
  const bytes = parseHexBytes(input);
  if (!bytes || !bytes.length) return [];

  const candidates: XorCandidate[] = [];
  for (let key = 1; key <= 255; key++) {
    let text = '';
    for (let i = 0; i < bytes.length; i++) {
      const ch = bytes[i] ^ key;
      text += ch >= 32 && ch <= 126 ? String.fromCharCode(ch) : '.';
    }
    const rawScore = printableScore(
      Array.from(bytes, (b) => String.fromCharCode(b ^ key)).join('')
    );
    candidates.push({
      keyHex: `0x${key.toString(16).toUpperCase().padStart(2, '0')}`,
      keyDec: key,
      score: Math.round(rawScore * 10) / 10,
      output: text,
    });
  }
  return candidates.sort((a, b) => b.score - a.score).slice(0, topN);
}

export function decodeRot13(input: string): string {
  return input.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

export function decodeUrl(input: string): string {
  try {
    return decodeURIComponent(input.replace(/\+/g, ' '));
  } catch {
    return '[Error] Malformed percent-encoded URL string.';
  }
}

export function extractAsciiStrings(input: string, minLen = 4): string[] {
  const regex = new RegExp(`[\\x20-\\x7E]{${Math.max(2, minLen)},}`, 'g');
  const matches = input.match(regex) ?? [];
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const m of matches) {
    const trimmed = m.trim();
    if (trimmed.length >= minLen && !seen.has(trimmed)) {
      seen.add(trimmed);
      unique.push(trimmed);
    }
  }
  return unique.slice(0, 200);
}

export function extractIocs(text: string): {
  domains: string[];
  ips: string[];
  urls: string[];
  hashes: string[];
  registry: string[];
  emails: string[];
} {
  const uniq = (arr: string[] | null) => Array.from(new Set(arr ?? [])).slice(0, 30);
  const urls = uniq(text.match(/https?:\/\/[^\s"'<>]+/gi));
  const ips = uniq(
    text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g)
  );
  const hashes = uniq(text.match(/\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b/g));
  const registry = uniq(text.match(/HK(?:LM|CU|CR|U|CC)\\[^\s"'|;]+/gi));
  const emails = uniq(text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g));
  const rawDomains =
    text.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:example|local|com|net|org|io|ru|cn|xyz|top|info|biz|co|gov|edu)\b/gi) ??
    [];
  const domains = uniq(
    rawDomains.filter((d) => !/\.(?:exe|dll|ps1|lnk|pdf|txt|log|json|py|zip|apk)$/i.test(d))
  );
  return { domains, ips, urls, hashes, registry, emails };
}

export function shannonEntropy(data: Uint8Array | string): number {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  if (!bytes.length) return 0;
  const freq = new Array<number>(256).fill(0);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] === 0) continue;
    const p = freq[i] / bytes.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

export async function sha256Hex(data: ArrayBuffer | string): Promise<string> {
  const buf = typeof data === 'string' ? new TextEncoder().encode(data).buffer : data;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hash = await crypto.subtle.digest('SHA-256', buf);
    return Array.from(new Uint8Array(hash))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return '[Unavailable: requires Web Crypto API]';
}

export function buildHexDumpLines(textOrHex: string, isHex = false): Array<{ offset: string; hex: string; ascii: string }> {
  const bytes = isHex
    ? parseHexBytes(textOrHex) ?? new Uint8Array()
    : new TextEncoder().encode(textOrHex);
  const lines: Array<{ offset: string; hex: string; ascii: string }> = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const hexPart = Array.from(slice)
      .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
      .join(' ')
      .padEnd(47, ' ');
    const asciiPart = Array.from(slice)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
      .join('');
    lines.push({
      offset: i.toString(16).toUpperCase().padStart(8, '0'),
      hex: hexPart,
      ascii: asciiPart,
    });
  }
  return lines;
}
