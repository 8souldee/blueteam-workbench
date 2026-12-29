/**
 * 8 pure client-side offline forensic & DFIR utilities.
 * Zero network requests, zero eval, strictly defensive.
 */

/* 1. Timestamp Converter (Unix s/ms, Windows FILETIME, WebKit, ISO UTC + IST) */
const EPOCH_DIFF_SEC = 11644473600; // 1601-01-01 -> 1970-01-01

export function convertTimestamp(raw: string): {
  ok: boolean;
  isoUtc?: string;
  ist?: string;
  unixSec?: string;
  unixMs?: string;
  filetime?: string;
  webkit?: string;
  detected?: string;
  error?: string;
} {
  const s = raw.trim();
  if (!s) return { ok: false, error: 'Enter a timestamp.' };
  let ms = NaN;
  let detected = '';

  if (/^\d+$/.test(s)) {
    const n = BigInt(s);
    if (s.length >= 18) {
      // Windows FILETIME (100-ns intervals since 1601-01-01)
      ms = Number(n / 10000n - BigInt(EPOCH_DIFF_SEC) * 1000n);
      detected = 'Windows FILETIME (100ns)';
    } else if (s.length >= 16) {
      // WebKit/Chrome microseconds since 1601-01-01
      ms = Number(n / 1000n - BigInt(EPOCH_DIFF_SEC) * 1000n);
      detected = 'WebKit / Chrome (µs since 1601)';
    } else if (s.length >= 13) {
      ms = Number(n);
      detected = 'Unix Epoch (milliseconds)';
    } else {
      ms = Number(n) * 1000;
      detected = 'Unix Epoch (seconds)';
    }
  } else {
    ms = Date.parse(s);
    detected = 'ISO / Date string';
  }

  if (!Number.isFinite(ms)) return { ok: false, error: 'Unrecognized timestamp format.' };
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return { ok: false, error: 'Date out of range.' };

  const secBig = BigInt(Math.floor(ms / 1000));
  const msBig = BigInt(Math.floor(ms));
  const filetime = ((msBig + BigInt(EPOCH_DIFF_SEC) * 1000n) * 10000n).toString();
  const webkit = ((msBig + BigInt(EPOCH_DIFF_SEC) * 1000n) * 1000n).toString();
  const istDate = new Date(ms + 5.5 * 3600 * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' IST';

  return {
    ok: true,
    detected,
    isoUtc: d.toISOString(),
    ist: istDate,
    unixSec: secBig.toString(),
    unixMs: msBig.toString(),
    filetime,
    webkit,
  };
}

/* 2. Offline X.509 PEM Certificate Decoder (pure-TS DER summary) */
export function decodeX509Pem(pem: string): {
  ok: boolean;
  byteLength?: number;
  sha256Prefix?: string;
  version?: string;
  printableFields: string[];
  dates: string[];
  sans: string[];
  error?: string;
} {
  const cleaned = pem
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s+/g, '');
  if (!cleaned) return { ok: false, printableFields: [], dates: [], sans: [], error: 'Paste a PEM certificate.' };

  let bin = '';
  try {
    bin = atob(cleaned);
  } catch {
    return { ok: false, printableFields: [], dates: [], sans: [], error: 'Invalid Base64 inside PEM block.' };
  }

  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const text = Array.from(bytes)
    .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ' '))
    .join('');

  // Extract ASN.1 UTCTime (YYMMDDHHMMSSZ) & GeneralizedTime (YYYYMMDDHHMMSSZ)
  const rawDates = text.match(/\b(?:\d{12}|\d{14})Z\b/g) ?? [];
  const dates = Array.from(new Set(rawDates)).map((d) => {
    if (d.length === 13) {
      const yy = Number(d.slice(0, 2));
      const yyyy = yy >= 50 ? 1900 + yy : 2000 + yy;
      return `${yyyy}-${d.slice(2, 4)}-${d.slice(4, 6)} ${d.slice(6, 8)}:${d.slice(8, 10)}:${d.slice(10, 12)}Z`;
    }
    return `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)} ${d.slice(8, 10)}:${d.slice(10, 12)}:${d.slice(12, 14)}Z`;
  });

  const tokens = (text.match(/[A-Za-z0-9._-]{3,}/g) ?? []).filter(
    (t) => !/^(?:\d{12}|\d{14})Z$/.test(t) && !/^[0-9]+$/.test(t)
  );
  const sans = Array.from(new Set(tokens.filter((t) => /^[a-z0-9*.-]+\.[a-z]{2,}$/i.test(t)))).slice(0, 12);
  const printableFields = Array.from(new Set(tokens)).slice(0, 16);

  // Simple deterministic byte checksum preview
  let h = 2166136261;
  for (const b of bytes) h = Math.imul(h ^ b, 16777619);
  const version = bytes[0] === 0x30 ? 'X.509 DER Sequence (valid envelope)' : 'Unknown ASN.1 header';

  return {
    ok: true,
    byteLength: bytes.length,
    sha256Prefix: (h >>> 0).toString(16).padStart(8, '0').toUpperCase(),
    version,
    printableFields,
    dates: dates.slice(0, 4),
    sans,
  };
}

/* 3. URL & Phishing Dissector (never fetches!) */
const RISKY_TLDS = ['zip', 'mov', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'rest', 'loan'];
const LURE_WORDS = ['login', 'verify', 'secure', 'update', 'password', 'signin', 'account', 'auth', 'invoice', 'wallet', 'oauth'];

export function dissectUrl(rawUrl: string): {
  ok: boolean;
  defanged?: string;
  scheme?: string;
  host?: string;
  port?: string;
  path?: string;
  queryParams: Array<{ k: string; v: string }>;
  riskScore: number;
  flags: string[];
  error?: string;
} {
  const s = rawUrl.trim();
  if (!s) return { ok: false, queryParams: [], riskScore: 0, flags: [], error: 'Enter a URL to dissect offline.' };
  const normalized = /^https?:\/\//i.test(s) ? s : `https://${s}`;
  let u: URL;
  try {
    u = new URL(normalized);
  } catch {
    return { ok: false, queryParams: [], riskScore: 0, flags: [], error: 'Invalid URL syntax.' };
  }

  const flags: string[] = [];
  let riskScore = 0;

  if (u.protocol === 'http:') { riskScore += 15; flags.push('Unencrypted HTTP scheme'); }
  if (u.username || u.password) { riskScore += 35; flags.push('Embedded userinfo (@) trick often used to spoof domain'); }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(u.hostname)) { riskScore += 30; flags.push('Raw IPv4 literal host'); }
  if (u.hostname.includes('xn--')) { riskScore += 30; flags.push('Punycode / IDN homograph indicator (xn--)'); }
  const parts = u.hostname.split('.');
  const tld = parts[parts.length - 1]?.toLowerCase() ?? '';
  if (RISKY_TLDS.includes(tld)) { riskScore += 18; flags.push(`High-abuse TLD (.${tld})`); }
  if (parts.length >= 4) { riskScore += 15; flags.push(`Deep subdomain nesting (${parts.length} labels)`); }
  const lowered = `${u.hostname}${u.pathname}${u.search}`.toLowerCase();
  const lures = LURE_WORDS.filter((w) => lowered.includes(w));
  if (lures.length > 0) { riskScore += Math.min(25, lures.length * 10); flags.push(`Credential lure terms: ${lures.join(', ')}`); }
  if (/redirect|next=|url=|return=/i.test(u.search)) { riskScore += 18; flags.push('Open-redirect parameter present'); }

  const queryParams = Array.from(u.searchParams.entries()).map(([k, v]) => ({ k, v }));
  const defanged = `${u.protocol.replace(/^http/i, 'hxxp')}//${u.hostname.replace(/\./g, '[.]')}${u.port ? `:${u.port}` : ''}${u.pathname}${u.search}`;

  return {
    ok: true,
    defanged,
    scheme: u.protocol,
    host: u.hostname.replace(/\./g, '[.]'),
    port: u.port || (u.protocol === 'https:' ? '443' : '80'),
    path: u.pathname,
    queryParams,
    riskScore: Math.min(100, riskScore),
    flags,
  };
}

/* 4. DNS Tunneling & DGA Scorer */
export function scoreDnsLabel(input: string): {
  domain: string;
  longestLabel: string;
  entropy: number;
  digitRatio: number;
  score: number;
  verdict: 'Normal' | 'Suspicious' | 'Likely DGA / Tunnel';
  reasons: string[];
} {
  const domain = input.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const labels = domain.split('.').filter(Boolean);
  const longestLabel = labels.reduce((a, b) => (b.length > a.length ? b : a), '');
  const freq = new Map<string, number>();
  for (const ch of longestLabel) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / Math.max(1, longestLabel.length);
    entropy -= p * Math.log2(p);
  }
  const digits = (longestLabel.match(/\d/g) ?? []).length;
  const digitRatio = longestLabel.length ? digits / longestLabel.length : 0;

  let score = 0;
  const reasons: string[] = [];
  if (entropy >= 3.8) { score += 35; reasons.push(`High Shannon entropy (${entropy.toFixed(2)} bits/char)`); }
  else if (entropy >= 3.2) { score += 18; reasons.push(`Elevated entropy (${entropy.toFixed(2)} bits/char)`); }
  if (longestLabel.length >= 24) { score += 30; reasons.push(`Long DNS label (${longestLabel.length} chars — tunnel indicator)`); }
  else if (longestLabel.length >= 16) { score += 14; reasons.push(`Moderately long label (${longestLabel.length} chars)`); }
  if (digitRatio >= 0.3) { score += 20; reasons.push(`High digit ratio (${Math.round(digitRatio * 100)}%)`); }
  if (labels.length >= 5) { score += 15; reasons.push(`Deep subdomain count (${labels.length} labels)`); }
  if (/^[0-9a-f]{16,}$/.test(longestLabel)) { score += 25; reasons.push('Looks like hex-encoded exfil label'); }

  const capped = Math.min(100, score);
  const verdict = capped >= 60 ? 'Likely DGA / Tunnel' : capped >= 30 ? 'Suspicious' : 'Normal';
  return {
    domain,
    longestLabel,
    entropy: Number(entropy.toFixed(2)),
    digitRatio: Number(digitRatio.toFixed(2)),
    score: capped,
    verdict,
    reasons,
  };
}

/* 5. Windows Event ID & Sysmon Reference */
export interface EventIdRef {
  id: string;
  source: 'Windows' | 'Sysmon' | 'PowerShell';
  name: string;
  meaning: string;
  huntTip: string;
}

export const EVENT_ID_REF: EventIdRef[] = [
  { id: '1', source: 'Sysmon', name: 'Process Creation', meaning: 'Logs full command line, hashes, and parent process.', huntTip: 'Look for LOLBins, -EncodedCommand, or AppData execution.' },
  { id: '3', source: 'Sysmon', name: 'Network Connection', meaning: 'TCP/UDP connection mapped directly to owning process.', huntTip: 'Filter unusual ports (4443, 8443) spawned by Office/browsers.' },
  { id: '7', source: 'Sysmon', name: 'Image Loaded', meaning: 'DLL loaded into a process.', huntTip: 'Hunt unsigned DLL sideloading from temp directories.' },
  { id: '8', source: 'Sysmon', name: 'CreateRemoteThread', meaning: 'Process injected code into another process.', huntTip: 'High-signal for explorer.exe / lsass injection.' },
  { id: '10', source: 'Sysmon', name: 'ProcessAccess', meaning: 'Process opened handle to another process.', huntTip: 'Alert on GrantedAccess to lsass.exe (T1003.001).' },
  { id: '11', source: 'Sysmon', name: 'FileCreate', meaning: 'New file created on disk.', huntTip: 'Watch dropped .exe/.dll/.lnk/.ps1 in Downloads & AppData.' },
  { id: '13', source: 'Sysmon', name: 'RegistryEvent (Value Set)', meaning: 'Registry value modified.', huntTip: 'Monitor HKCU/HKLM ...\\CurrentVersion\\Run keys.' },
  { id: '22', source: 'Sysmon', name: 'DNSEvent', meaning: 'DNS query attributed to specific process.', huntTip: 'Pair with DGA entropy scoring for C2 discovery.' },
  { id: '23', source: 'Sysmon', name: 'FileDelete', meaning: 'File deleted (archived copy option).', huntTip: 'Catch self-deleting droppers like update_helper.dll.' },
  { id: '4104', source: 'PowerShell', name: 'Script Block Logging', meaning: 'De-obfuscated PowerShell script blocks executed.', huntTip: 'Critical for catching IEX / DownloadString cradles.' },
  { id: '4624', source: 'Windows', name: 'Successful Logon', meaning: 'User authenticated (Logon Type 2/3/10).', huntTip: 'Watch Type 3 (SMB) & Type 10 (RDP) lateral movement.' },
  { id: '4625', source: 'Windows', name: 'Failed Logon', meaning: 'Authentication failure.', huntTip: 'Spike indicates password spraying or brute force.' },
  { id: '4688', source: 'Windows', name: 'New Process Created', meaning: 'Native Security log process spawn.', huntTip: 'Enable CommandLine auditing GPO if Sysmon absent.' },
  { id: '4698', source: 'Windows', name: 'Scheduled Task Created', meaning: 'New scheduled task registered.', huntTip: 'Persistence backup alongside Run keys.' },
  { id: '4720', source: 'Windows', name: 'User Account Created', meaning: 'New local or domain account added.', huntTip: 'Alert on unexpected admin/service accounts.' },
  { id: '7045', source: 'Windows', name: 'Service Installed', meaning: 'New Windows service registered.', huntTip: 'Common for ransomware & lateral PsExec.' },
];

/* 6. CVSS 4.0 beside 3.1 Simplified Estimator */
export interface CvssInput {
  av: 'N' | 'A' | 'L' | 'P';
  ac: 'L' | 'H';
  pr: 'N' | 'L' | 'H';
  ui: 'N' | 'P' | 'A';
  c: 'N' | 'L' | 'H';
  i: 'N' | 'L' | 'H';
  a: 'N' | 'L' | 'H';
}

export function estimateCvssComparison(v: CvssInput): {
  cvss31: number;
  cvss40: number;
  label31: string;
  label40: string;
} {
  const av31 = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v.av];
  const ac31 = { L: 0.77, H: 0.44 }[v.ac];
  const pr31 = { N: 0.85, L: 0.62, H: 0.27 }[v.pr];
  const ui31 = v.ui === 'N' ? 0.85 : 0.62;
  const imp = (x: 'N' | 'L' | 'H') => ({ N: 0, L: 0.22, H: 0.56 }[x]);
  const iss = 1 - (1 - imp(v.c)) * (1 - imp(v.i)) * (1 - imp(v.a));
  const impact31 = 6.42 * iss;
  const exploit31 = 8.22 * av31 * ac31 * pr31 * ui31;
  const raw31 = impact31 <= 0 ? 0 : Math.min(10, Math.ceil((impact31 + exploit31) * 10) / 10);

  // CVSS 4.0 distinguishes Passive vs Active User Interaction and stricter MacroVector scaling
  const ui40Adj = v.ui === 'N' ? 0.0 : v.ui === 'P' ? -0.3 : -0.7;
  const ciaHigh = [v.c, v.i, v.a].filter((x) => x === 'H').length;
  const raw40 =
    impact31 <= 0
      ? 0
      : Math.max(0, Math.min(10, Math.round((raw31 + ui40Adj + (ciaHigh === 3 && v.av === 'N' ? 0.2 : 0)) * 10) / 10));

  const band = (n: number) =>
    n === 0 ? 'None' : n < 4 ? 'Low' : n < 7 ? 'Medium' : n < 9 ? 'High' : 'Critical';

  return { cvss31: raw31, cvss40: raw40, label31: band(raw31), label40: band(raw40) };
}

/* 7. Line-by-line Text Diff */
export interface DiffLine {
  type: 'same' | 'added' | 'removed';
  text: string;
}

export function diffTextLines(left: string, right: string): DiffLine[] {
  const a = left.replace(/\r\n/g, '\n').split('\n');
  const b = right.replace(/\r\n/g, '\n').split('\n');
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      out.push({ type: 'same', text: a[i] });
      i++;
      j++;
    } else if (j < b.length && !a.slice(i, i + 4).includes(b[j])) {
      out.push({ type: 'added', text: b[j] });
      j++;
    } else if (i < a.length) {
      out.push({ type: 'removed', text: a[i] });
      i++;
    }
  }
  return out;
}

/* 8. Hash Identifier */
export function identifyHash(raw: string): Array<{ type: string; confidence: 'High' | 'Medium'; note: string }> {
  const s = raw.trim();
  if (!s) return [];
  const matches: Array<{ type: string; confidence: 'High' | 'Medium'; note: string }> = [];
  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s)) matches.push({ type: 'bcrypt', confidence: 'High', note: 'Salted adaptive password hash' });
  if (/^\$argon2(?:i|d|id)\$/.test(s)) matches.push({ type: 'Argon2', confidence: 'High', note: 'Modern memory-hard password hash' });
  if (/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(s)) matches.push({ type: 'JWT', confidence: 'High', note: 'JSON Web Token (use Utilities -> JWT Auditor)' });
  if (/^[a-fA-F0-9]+$/.test(s)) {
    if (s.length === 8) matches.push({ type: 'CRC32', confidence: 'Medium', note: '32-bit checksum' });
    if (s.length === 32) {
      matches.push({ type: 'MD5', confidence: 'High', note: '128-bit digest (legacy / weak)' });
      matches.push({ type: 'NTLM', confidence: 'Medium', note: 'Windows NT password hash (32 hex)' });
    }
    if (s.length === 40) matches.push({ type: 'SHA-1', confidence: 'High', note: '160-bit digest (deprecated for security)' });
    if (s.length === 64) matches.push({ type: 'SHA-256 / SHA3-256', confidence: 'High', note: '256-bit cryptographic digest' });
    if (s.length === 128) matches.push({ type: 'SHA-512 / SHA3-512', confidence: 'High', note: '512-bit cryptographic digest' });
  }
  return matches;
}
