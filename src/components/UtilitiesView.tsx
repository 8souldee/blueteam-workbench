import { useMemo, useState } from 'react';
import {
  Wrench,
  KeyRound,
  ShieldCheck,
  Coins,
  Network,
  Gauge,
  FileCode2,
  Copy,
  Check,
  AlertTriangle,
} from 'lucide-react';
import { decodeBase64 } from '../utils/cryptoLab';

type UtilTab = 'jwt' | 'headers' | 'crypto' | 'password' | 'cidr' | 'cvss' | 'rules';

function b64UrlDecode(seg: string): string {
  const padded = seg.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(seg.length / 4) * 4, '=');
  return decodeBase64(padded, false);
}

function ipToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const v = Number(p);
    if (v < 0 || v > 255) return null;
    num = ((num << 8) | v) >>> 0;
  }
  return num;
}

function intToIp(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

const SAMPLE_JWT =
  'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJtLnBhdGVsIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjE3MDAwMDM2MDB9.';

const SAMPLE_HEADERS = `HTTP/1.1 200 OK
Server: nginx/1.18.0
Access-Control-Allow-Origin: *
Set-Cookie: session=demo123; Path=/
Content-Type: application/json`;

const SAMPLE_SOLIDITY = `// Sample Solidity audit snippet (defensive review)
function withdraw(uint amount) public {
  require(tx.origin == owner, "not owner");
  (bool ok, ) = msg.sender.call{value: amount}("");
  require(ok);
  balances[msg.sender] -= amount; // State update AFTER external call (reentrancy!)
}`;

export function UtilitiesView() {
  const [tab, setTab] = useState<UtilTab>('jwt');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // JWT
  const [jwt, setJwt] = useState(SAMPLE_JWT);

  // HTTP Headers
  const [headersRaw, setHeadersRaw] = useState(SAMPLE_HEADERS);

  // Crypto / Web3
  const [cryptoInput, setCryptoInput] = useState(SAMPLE_SOLIDITY);

  // Password
  const [pwd, setPwd] = useState('Summer2026!');

  // CIDR
  const [cidr, setCidr] = useState('10.14.22.0/24');

  // CVSS
  const [av, setAv] = useState<'N' | 'A' | 'L' | 'P'>('N');
  const [ac, setAc] = useState<'L' | 'H'>('L');
  const [pr, setPr] = useState<'N' | 'L' | 'H'>('N');
  const [ui, setUi] = useState<'N' | 'R'>('R');
  const [ci, setCi] = useState<'H' | 'L' | 'N'>('H');
  const [ii, setIi] = useState<'H' | 'L' | 'N'>('H');
  const [ai, setAi] = useState<'H' | 'L' | 'N'>('H');

  // Sigma / YARA Builder
  const [ruleName, setRuleName] = useState('DarkLedger_QuasarRAT');
  const [ruleProc, setRuleProc] = useState('svch0st_upd.exe');
  const [ruleDomain, setRuleDomain] = useState('sync-edge.cobalt-relay.example');
  const [ruleReg, setRuleReg] = useState('WinTelemetrySync');
  const [ruleMutex, setRuleMutex] = useState('Global\\QL_RAT_2026_MUTEX');

  const copyText = (k: string, t: string) => {
    navigator.clipboard?.writeText(t).catch(() => {});
    setCopiedKey(k);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  // JWT analysis
  const jwtAnalysis = useMemo(() => {
    const parts = jwt.trim().split('.');
    if (parts.length < 2) return { valid: false, error: 'JWT must have at least header.payload.signature' };
    try {
      const header = JSON.parse(b64UrlDecode(parts[0]));
      const payload = JSON.parse(b64UrlDecode(parts[1]));
      const issues: Array<{ sev: 'CRITICAL' | 'HIGH' | 'MEDIUM'; msg: string }> = [];
      const alg = String(header.alg ?? '').toLowerCase();
      if (alg === 'none' || !alg) issues.push({ sev: 'CRITICAL', msg: 'Unsigned token (alg: none) — trivially forgeable!' });
      if (!parts[2]) issues.push({ sev: 'CRITICAL', msg: 'Empty signature segment — server MUST reject unsigned JWTs.' });
      if (alg === 'hs256') issues.push({ sev: 'MEDIUM', msg: 'HS256 uses a shared secret — ensure 256+ bit random key or prefer RS256/EdDSA.' });
      if (!payload.exp) issues.push({ sev: 'HIGH', msg: 'Missing `exp` claim — token never expires.' });
      else if (payload.exp * 1000 < Date.now()) issues.push({ sev: 'MEDIUM', msg: 'Token is expired relative to current clock.' });
      if (!payload.aud || !payload.iss) issues.push({ sev: 'MEDIUM', msg: 'Missing `aud`/`iss` claims — vulnerable to cross-service replay.' });
      if (/password|secret|private|ssn/i.test(JSON.stringify(payload))) issues.push({ sev: 'HIGH', msg: 'Sensitive field name found inside Base64-readable JWT payload.' });
      return { valid: true, header, payload, issues, hasSig: Boolean(parts[2]) };
    } catch {
      return { valid: false, error: 'Failed to decode Base64URL JSON segments.' };
    }
  }, [jwt]);

  // Header grading
  const headerAudit = useMemo(() => {
    const low = headersRaw.toLowerCase();
    const checks = [
      { key: 'Content-Security-Policy', ok: low.includes('content-security-policy:'), weight: 22, fix: "Add CSP restricting script-src to 'self'." },
      { key: 'Strict-Transport-Security', ok: low.includes('strict-transport-security:'), weight: 18, fix: 'Add HSTS: max-age=31536000; includeSubDomains.' },
      { key: 'X-Content-Type-Options: nosniff', ok: low.includes('x-content-type-options: nosniff'), weight: 12, fix: 'Add X-Content-Type-Options: nosniff.' },
      { key: 'X-Frame-Options / frame-ancestors', ok: low.includes('x-frame-options:') || low.includes('frame-ancestors'), weight: 12, fix: 'Add X-Frame-Options: DENY.' },
      { key: 'Referrer-Policy', ok: low.includes('referrer-policy:'), weight: 8, fix: 'Add Referrer-Policy: strict-origin-when-cross-origin.' },
      { key: 'Strict CORS (no wildcard *)', ok: !/access-control-allow-origin:\s*\*/i.test(headersRaw), weight: 14, fix: 'Replace `*` with explicit allowed origins.' },
      { key: 'Secure Cookie Flags', ok: !low.includes('set-cookie:') || (low.includes('httponly') && low.includes('secure')), weight: 14, fix: 'Add HttpOnly; Secure; SameSite=Lax to cookies.' },
    ];
    const score = checks.reduce((sum, c) => sum + (c.ok ? c.weight : 0), 0);
    const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
    return { checks, score, grade };
  }, [headersRaw]);

  // Crypto / Web3 analysis
  const cryptoAudit = useMemo(() => {
    const s = cryptoInput.trim();
    const findings: Array<{ sev: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'; title: string; fix: string }> = [];
    if (/^(bc1[ac-hj-np-z02-9]{25,80}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(s)) {
      findings.push({ sev: 'LOW', title: 'Valid Bitcoin Address Format Detected', fix: 'Verify off-chain attribution & sanctions/abuse intel via authorized threat-intel APIs.' });
    }
    if (/^0x[a-fA-F0-9]{40}$/.test(s)) {
      findings.push({ sev: 'LOW', title: 'Valid EVM (Ethereum/L2) Address Format Detected', fix: 'Audit EIP-55 checksum and contract verification status before interacting.' });
    }
    if (/tx\.origin/i.test(s)) findings.push({ sev: 'HIGH', title: 'Phishing-Prone `tx.origin` Authorization', fix: 'Replace `tx.origin` with `msg.sender` for access control.' });
    if (/\.call\{value:/i.test(s) && /balances\[[^\]]+\]\s*[-=]/i.test(s)) {
      const callIdx = s.search(/\.call\{value:/i);
      const balIdx = s.search(/balances\[[^\]]+\]\s*[-=]/i);
      if (balIdx > callIdx) {
        findings.push({ sev: 'CRITICAL', title: 'Potential Reentrancy (CEI Violation)', fix: 'Update state BEFORE external `.call` and apply `ReentrancyGuard`.' });
      }
    }
    if (/delegatecall|selfdestruct/i.test(s)) findings.push({ sev: 'CRITICAL', title: 'High-Risk `delegatecall` / `selfdestruct` Primitive', fix: 'Restrict strictly to audited immutable proxy patterns & governance timelocks.' });
    if (/(?:\b[a-z]{3,8}\b\s+){11}\b[a-z]{3,8}\b/i.test(s) && /seed|mnemonic|wallet|phrase/i.test(s)) {
      findings.push({ sev: 'CRITICAL', title: 'Possible Seed / Mnemonic Phrase Exposure', fix: 'Treat wallet as compromised; move funds immediately to a fresh hardware wallet.' });
    }
    if (/0x[a-fA-F0-9]{64}/.test(s) && /key|priv|secret/i.test(s)) {
      findings.push({ sev: 'CRITICAL', title: 'Possible Hardcoded 256-bit Private Key', fix: 'Revoke key immediately and use KMS/MPC/hardware signing.' });
    }
    return findings;
  }, [cryptoInput]);

  // Password entropy
  const pwdStats = useMemo(() => {
    let pool = 0;
    if (/[a-z]/.test(pwd)) pool += 26;
    if (/[A-Z]/.test(pwd)) pool += 26;
    if (/\d/.test(pwd)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pwd)) pool += 33;
    const entropy = pool > 0 ? Math.round(pwd.length * Math.log2(pool) * 10) / 10 : 0;
    const strength = entropy >= 80 ? 'VERY STRONG' : entropy >= 60 ? 'STRONG' : entropy >= 40 ? 'MODERATE' : 'WEAK';
    const guesses = Math.pow(2, entropy);
    const gpuSec = guesses / 1e10; // ~10B guesses/sec fast hash cluster
    const humanTime = (sec: number) => {
      if (sec < 60) return `${Math.max(1, Math.round(sec))} sec`;
      if (sec < 3600) return `${Math.round(sec / 60)} min`;
      if (sec < 86400) return `${Math.round(sec / 3600)} hrs`;
      if (sec < 31536000) return `${Math.round(sec / 86400)} days`;
      return `${(sec / 31536000).toExponential(1)} yrs`;
    };
    return {
      pool,
      entropy,
      strength,
      gpuCrack: humanTime(gpuSec),
      onlineCrack: humanTime(guesses / 10),
    };
  }, [pwd]);

  // CIDR calc
  const cidrInfo = useMemo(() => {
    const [ipStr, prefixStr] = cidr.trim().split('/');
    const prefix = Number(prefixStr);
    const ip = ipToInt(ipStr ?? '');
    if (ip === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const wildcard = (~mask) >>> 0;
    const network = (ip & mask) >>> 0;
    const broadcast = (network | wildcard) >>> 0;
    const total = Math.pow(2, 32 - prefix);
    const usable = prefix >= 31 ? total : Math.max(0, total - 2);
    return {
      network: intToIp(network),
      broadcast: intToIp(broadcast),
      mask: intToIp(mask),
      wildcard: intToIp(wildcard),
      first: prefix >= 31 ? intToIp(network) : intToIp(network + 1),
      last: prefix >= 31 ? intToIp(broadcast) : intToIp(broadcast - 1),
      usable,
      prefix,
    };
  }, [cidr]);

  // CVSS v3.1-style estimator
  const cvss = useMemo(() => {
    const avW = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[av];
    const acW = { L: 0.77, H: 0.44 }[ac];
    const prW = { N: 0.85, L: 0.62, H: 0.27 }[pr];
    const uiW = { N: 0.85, R: 0.62 }[ui];
    const m = { H: 0.56, L: 0.22, N: 0 };
    const iss = 1 - (1 - m[ci]) * (1 - m[ii]) * (1 - m[ai]);
    const impact = 6.42 * iss;
    const exploitability = 8.22 * avW * acW * prW * uiW;
    const raw = iss <= 0 ? 0 : Math.min(10, Math.ceil((impact + exploitability) * 10) / 10);
    const tier = raw >= 9 ? 'CRITICAL' : raw >= 7 ? 'HIGH' : raw >= 4 ? 'MEDIUM' : raw > 0 ? 'LOW' : 'NONE';
    const sla = raw >= 9 ? 'Patch / Mitigate < 24h' : raw >= 7 ? 'SLA < 7 days' : raw >= 4 ? 'SLA < 30 days' : 'Standard cycle';
    return { score: raw.toFixed(1), tier, sla, vector: `CVSS:3.1/AV:${av}/AC:${ac}/PR:${pr}/UI:${ui}/S:U/C:${ci}/I:${ii}/A:${ai}` };
  }, [av, ac, pr, ui, ci, ii, ai]);

  // Sigma + YARA generator
  const sigmaRule = `title: Detect ${ruleName} Activity
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  sel_proc:
    Image|endswith: '\\${ruleProc}'
  sel_reg:
    TargetObject|contains: '${ruleReg}'
  condition: sel_proc or sel_reg
level: critical
tags: [attack.persistence, attack.t1547.001, attack.command_and_control]`;

  const yaraRule = `rule ${ruleName.replace(/[^A-Za-z0-9_]/g, '_')} {
  meta:
    author = "BlueTeam Workbench Rule Studio"
    c2_ioc = "${ruleDomain}"
  strings:
    $proc  = "${ruleProc}" ascii wide nocase
    $reg   = "${ruleReg}" ascii wide
    $mutex = "${ruleMutex.replace(/\\/g, '\\\\')}" ascii wide
  condition:
    uint16(0) == 0x5A4D and (2 of them)
}`;

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Wrench size={21} className="text-cyan" />
            SecOps Power Utilities — Crypto, JWT, Headers, CVSS &amp; Rules
          </h1>
          <p className="view-subtitle">
            7 real client-side security engineering utilities — zero external API calls, works completely offline on laptop &amp; phone.
          </p>
        </div>
      </div>

      <div className="tab-strip">
        <button className={`tab-btn ${tab === 'jwt' ? 'active' : ''}`} onClick={() => setTab('jwt')}><KeyRound size={13} /> JWT Auditor</button>
        <button className={`tab-btn ${tab === 'headers' ? 'active-emerald' : ''}`} onClick={() => setTab('headers')}><ShieldCheck size={13} /> HTTP Headers</button>
        <button className={`tab-btn ${tab === 'crypto' ? 'active-amber' : ''}`} onClick={() => setTab('crypto')}><Coins size={13} /> Crypto / Web3 Audit</button>
        <button className={`tab-btn ${tab === 'password' ? 'active-coral' : ''}`} onClick={() => setTab('password')}><KeyRound size={13} /> Password Entropy</button>
        <button className={`tab-btn ${tab === 'cidr' ? 'active' : ''}`} onClick={() => setTab('cidr')}><Network size={13} /> CIDR / Subnet</button>
        <button className={`tab-btn ${tab === 'cvss' ? 'active-red' : ''}`} onClick={() => setTab('cvss')}><Gauge size={13} /> CVSS Calculator</button>
        <button className={`tab-btn ${tab === 'rules' ? 'active-emerald' : ''}`} onClick={() => setTab('rules')}><FileCode2 size={13} /> Sigma &amp; YARA</button>
      </div>

      {tab === 'jwt' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card col">
            <label className="mono text-muted" style={{ fontSize: 12 }}>PASTE JWT TOKEN</label>
            <textarea className="textarea" rows={3} value={jwt} onChange={(e) => setJwt(e.target.value)} />
          </div>
          {jwtAnalysis.valid ? (
            <div className="grid-2">
              <div className="card col">
                <div className="card-title">Decoded Header &amp; Payload</div>
                <pre className="code-block" style={{ color: 'var(--cyan)' }}>{JSON.stringify(jwtAnalysis.header, null, 2)}</pre>
                <pre className="code-block" style={{ color: 'var(--emerald)' }}>{JSON.stringify(jwtAnalysis.payload, null, 2)}</pre>
              </div>
              <div className="card col">
                <div className="card-title">Security Findings ({jwtAnalysis.issues?.length ?? 0})</div>
                {jwtAnalysis.issues?.length === 0 ? (
                  <div className="alert-banner success">No obvious structural JWT flaws detected. Still verify signature server-side!</div>
                ) : jwtAnalysis.issues?.map((i, idx) => (
                  <div key={idx} className="alert-banner danger" style={{ padding: 9 }}>
                    <AlertTriangle size={14} style={{ flexShrink: 0 }} />
                    <span><strong>{i.sev}:</strong> {i.msg}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="alert-banner warn">{jwtAnalysis.error}</div>
          )}
        </div>
      )}

      {tab === 'headers' && (
        <div className="grid-2">
          <div className="card col">
            <div className="flex-between">
              <span className="card-title" style={{ margin: 0 }}>Raw HTTP Response Headers</span>
              <span className={`badge ${headerAudit.score >= 75 ? 'badge-ok' : headerAudit.score >= 50 ? 'badge-medium' : 'badge-critical'}`}>
                Grade {headerAudit.grade} ({headerAudit.score}/100)
              </span>
            </div>
            <textarea className="textarea" rows={9} value={headersRaw} onChange={(e) => setHeadersRaw(e.target.value)} />
          </div>
          <div className="card col">
            <div className="card-title">Header Hardening Audit</div>
            {headerAudit.checks.map((c) => (
              <div key={c.key} className="flex-between" style={{ borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6 }}>
                <div>
                  <div style={{ fontSize: 12.5, fontWeight: 600 }}>{c.key}</div>
                  {!c.ok && <div style={{ fontSize: 12, color: 'var(--amber)' }}>{c.fix}</div>}
                </div>
                <span className={`badge ${c.ok ? 'badge-ok' : 'badge-critical'}`}>{c.ok ? 'PASS' : 'MISSING'}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'crypto' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card col">
            <label className="mono text-muted" style={{ fontSize: 12 }}>
              PASTE BITCOIN/EVM ADDRESS OR SOLIDITY SMART CONTRACT SNIPPET (STATIC AUDIT ONLY)
            </label>
            <textarea className="textarea" rows={6} value={cryptoInput} onChange={(e) => setCryptoInput(e.target.value)} />
          </div>
          <div className="card col">
            <div className="card-title">Static Crypto / Web3 Findings ({cryptoAudit.length})</div>
            {cryptoAudit.length === 0 ? (
              <div className="alert-banner info">Paste a BTC/EVM address, Solidity contract, or check snippet for reentrancy/tx.origin/key exposure.</div>
            ) : cryptoAudit.map((f, i) => (
              <div key={i} style={{ padding: 10, borderRadius: 8, border: '1px solid var(--border-subtle)', background: 'var(--v2-inset)' }}>
                <span className={`badge ${f.sev === 'CRITICAL' ? 'badge-critical' : f.sev === 'HIGH' ? 'badge-high' : 'badge-cyan'}`}>{f.sev}</span>
                <strong style={{ marginLeft: 8, fontSize: 13 }}>{f.title}</strong>
                <div style={{ fontSize: 12, color: 'var(--emerald)', marginTop: 4 }}>Fix: {f.fix}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'password' && (
        <div className="card col" style={{ gap: 12 }}>
          <label className="mono text-muted" style={{ fontSize: 12 }}>TEST PASSWORD OR TOKEN (STAYS IN RAM — NEVER SENT ANYWHERE)</label>
          <input className="input mono" value={pwd} onChange={(e) => setPwd(e.target.value)} />
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Entropy</div>
              <div className="kpi-value text-cyan">{pwdStats.entropy} <span style={{ fontSize: 13 }}>bits</span></div>
              <div className="kpi-meta">{pwdStats.strength} · Pool {pwdStats.pool} chars</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Offline GPU (10B/s)</div>
              <div className="kpi-value text-amber">{pwdStats.gpuCrack}</div>
              <div className="kpi-meta">Fast unsalted hash worst-case</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Online Throttled (10/s)</div>
              <div className="kpi-value text-emerald">{pwdStats.onlineCrack}</div>
              <div className="kpi-meta">With MFA + rate limiting</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Length</div>
              <div className="kpi-value">{pwd.length}</div>
              <div className="kpi-meta">Target 16+ chars or passphrase</div>
            </div>
          </div>
        </div>
      )}

      {tab === 'cidr' && (
        <div className="card col" style={{ gap: 12 }}>
          <div className="flex-row">
            <label className="mono text-muted" style={{ fontSize: 12 }}>IPv4 / CIDR:</label>
            <input className="input mono" style={{ maxWidth: 220 }} value={cidr} onChange={(e) => setCidr(e.target.value)} />
            {['10.14.22.0/24', '192.168.10.0/26', '172.16.0.0/16'].map((p) => (
              <button key={p} className="btn btn-sm" onClick={() => setCidr(p)}>{p}</button>
            ))}
          </div>
          {cidrInfo ? (
            <div className="kpi-grid">
              <div className="kpi-card"><div className="kpi-label">Network / Broadcast</div><div className="mono text-cyan" style={{ fontSize: 15, fontWeight: 700 }}>{cidrInfo.network}</div><div className="kpi-meta">Bcast: {cidrInfo.broadcast}</div></div>
              <div className="kpi-card"><div className="kpi-label">Subnet / Wildcard</div><div className="mono text-emerald" style={{ fontSize: 15, fontWeight: 700 }}>{cidrInfo.mask}</div><div className="kpi-meta">ACL Wildcard: {cidrInfo.wildcard}</div></div>
              <div className="kpi-card"><div className="kpi-label">Usable Host Range</div><div className="mono" style={{ fontSize: 13.5, fontWeight: 700 }}>{cidrInfo.first}</div><div className="kpi-meta">to {cidrInfo.last}</div></div>
              <div className="kpi-card"><div className="kpi-label">Usable Hosts</div><div className="kpi-value text-amber">{cidrInfo.usable.toLocaleString()}</div><div className="kpi-meta">Isolate workstations from DC VLAN</div></div>
            </div>
          ) : (
            <div className="alert-banner warn">Enter valid IPv4 CIDR (e.g. 10.14.22.0/24).</div>
          )}
        </div>
      )}

      {tab === 'cvss' && (
        <div className="card col" style={{ gap: 14 }}>
          <div className="flex-between">
            <div>
              <div className="kpi-value" style={{ color: Number(cvss.score) >= 9 ? 'var(--crimson)' : Number(cvss.score) >= 7 ? 'var(--coral)' : 'var(--amber)' }}>
                {cvss.score} / 10 — {cvss.tier}
              </div>
              <div className="mono text-cyan" style={{ fontSize: 12 }}>{cvss.vector}</div>
            </div>
            <span className="badge badge-medium">{cvss.sla}</span>
          </div>
          <div className="grid-3">
            <label className="col" style={{ gap: 4 }}><span className="mono text-muted" style={{ fontSize: 12 }}>Attack Vector</span>
              <select className="select" value={av} onChange={(e) => setAv(e.target.value as typeof av)}>
                <option value="N">Network (N)</option><option value="A">Adjacent (A)</option><option value="L">Local (L)</option><option value="P">Physical (P)</option>
              </select>
            </label>
            <label className="col" style={{ gap: 4 }}><span className="mono text-muted" style={{ fontSize: 12 }}>Complexity</span>
              <select className="select" value={ac} onChange={(e) => setAc(e.target.value as typeof ac)}>
                <option value="L">Low (L)</option><option value="H">High (H)</option>
              </select>
            </label>
            <label className="col" style={{ gap: 4 }}><span className="mono text-muted" style={{ fontSize: 12 }}>Privileges Required</span>
              <select className="select" value={pr} onChange={(e) => setPr(e.target.value as typeof pr)}>
                <option value="N">None (N)</option><option value="L">Low (L)</option><option value="H">High (H)</option>
              </select>
            </label>
            <label className="col" style={{ gap: 4 }}><span className="mono text-muted" style={{ fontSize: 12 }}>User Interaction</span>
              <select className="select" value={ui} onChange={(e) => setUi(e.target.value as typeof ui)}>
                <option value="N">None (N)</option><option value="R">Required (R)</option>
              </select>
            </label>
            <label className="col" style={{ gap: 4 }}><span className="mono text-muted" style={{ fontSize: 12 }}>Confidentiality / Integrity</span>
              <select className="select" value={ci} onChange={(e) => { const v = e.target.value as typeof ci; setCi(v); setIi(v); }}>
                <option value="H">High (H)</option><option value="L">Low (L)</option><option value="N">None (N)</option>
              </select>
            </label>
            <label className="col" style={{ gap: 4 }}><span className="mono text-muted" style={{ fontSize: 12 }}>Availability</span>
              <select className="select" value={ai} onChange={(e) => setAi(e.target.value as typeof ai)}>
                <option value="H">High (H)</option><option value="L">Low (L)</option><option value="N">None (N)</option>
              </select>
            </label>
          </div>
        </div>
      )}

      {tab === 'rules' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card grid-2">
            <input className="input mono" value={ruleName} onChange={(e) => setRuleName(e.target.value)} placeholder="Rule name" />
            <input className="input mono" value={ruleProc} onChange={(e) => setRuleProc(e.target.value)} placeholder="Process image" />
            <input className="input mono" value={ruleDomain} onChange={(e) => setRuleDomain(e.target.value)} placeholder="C2 domain" />
            <input className="input mono" value={ruleReg} onChange={(e) => setRuleReg(e.target.value)} placeholder="Registry key" />
            <input className="input mono" value={ruleMutex} onChange={(e) => setRuleMutex(e.target.value)} placeholder="Mutex" />
          </div>
          <div className="grid-2">
            <div className="card col">
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>Sigma Rule (SIEM)</span>
                <button className="btn btn-sm btn-emerald" onClick={() => copyText('sigma', sigmaRule)}>
                  {copiedKey === 'sigma' ? <Check size={12} /> : <Copy size={12} />} Copy
                </button>
              </div>
              <pre className="code-block" style={{ color: 'var(--cyan)' }}>{sigmaRule}</pre>
            </div>
            <div className="card col">
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>YARA Rule (Endpoint / File)</span>
                <button className="btn btn-sm btn-emerald" onClick={() => copyText('yara', yaraRule)}>
                  {copiedKey === 'yara' ? <Check size={12} /> : <Copy size={12} />} Copy
                </button>
              </div>
              <pre className="code-block" style={{ color: 'var(--emerald)' }}>{yaraRule}</pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
