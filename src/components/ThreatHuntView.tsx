import { useMemo, useState } from 'react';
import {
  Radar,
  MailWarning,
  FileDiff,
  SearchCode,
  ShieldCheck,
  Copy,
  Check,
  Download,
  AlertTriangle,
} from 'lucide-react';
import { extractIocs, sha256Hex } from '../utils/cryptoLab';
import { DISK_ARTIFACTS, KILL_CHAIN_STAGES, SIEM_LOGS } from '../data/incidentData';

type HuntTab = 'logs' | 'email' | 'fim' | 'defang' | 'export';

const SAMPLE_AUTH_LOG = `Dec 27 01:14:02 edge-gw sshd[1021]: Failed password for invalid user admin from 198.51.100.77 port 51204 ssh2
Dec 27 01:14:03 edge-gw sshd[1022]: Failed password for root from 198.51.100.77 port 51205 ssh2
Dec 27 01:14:04 edge-gw sshd[1023]: Failed password for root from 198.51.100.77 port 51206 ssh2
Dec 27 01:14:05 edge-gw sshd[1024]: Failed password for root from 198.51.100.77 port 51207 ssh2
Dec 27 01:14:06 edge-gw nginx: 203.0.113.55 "GET /../../../etc/passwd HTTP/1.1" 400 ua="nikto/2.1.6"
Dec 27 01:14:09 edge-gw nginx: 203.0.113.55 "GET /search?q=1' UNION SELECT null,user()-- HTTP/1.1" 403 ua="sqlmap/1.8"
Dec 27 01:14:15 edge-gw app: callback https://sync-edge.cobalt-relay.example:4443/api/v2/beacon status=200
Dec 27 01:14:19 edge-gw app: sha256=6757fdbf08ab90c25bdbe9b85962138fb73a9bb58fa100f5ad52ea428806b503`;

const SAMPLE_EMAIL_HEADERS = `From: "Finance Payroll" <hr@micros0ft-verify.example>
Reply-To: urgent-claim@drop-box-mail.example
Return-Path: <bounce@203-0-113-77.relay.example>
To: m.patel@corp.example
Subject: URGENT: Q3_Invoice_Reconcile.pdf
Received: from mail.relay.example (203.0.113.77) by mx1.corp.example; Sat, 26 Dec 2026 08:11:40 +0000
Received: from unknown (198.51.100.42) by mail.relay.example; Sat, 26 Dec 2026 08:11:38 +0000
Authentication-Results: mx1.corp.example; spf=softfail (sender IP not permitted); dkim=fail; dmarc=fail action=none
X-Mailer: BulkSend/3.1`;

const SAMPLE_BASE = `PermitRootLogin no
PasswordAuthentication no
AllowUsers deploy ops
TLSMinVersion 1.3
MaxAuthTries 3`;

const SAMPLE_CURR = `PermitRootLogin yes
PasswordAuthentication yes
AllowUsers deploy ops temp_admin
TLSMinVersion 1.2
MaxAuthTries 10
AuthorizedKeysCommand /tmp/helper.sh`;

const REGEX_PRESETS: Array<{ label: string; pattern: string }> = [
  { label: 'IPv4', pattern: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b' },
  { label: 'SHA-256', pattern: '\\b[a-fA-F0-9]{64}\\b' },
  { label: 'URL', pattern: 'https?:\\/\\/[^\\s"\'<>]+' },
  { label: 'Email', pattern: '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}' },
  { label: 'Base64 (20+)', pattern: '\\b[A-Za-z0-9+/]{20,}={0,2}\\b' },
  { label: 'Registry Run', pattern: 'HK(?:LM|CU)\\\\[^\\s"\'|;]+' },
];

function defangText(s: string): string {
  return s
    .replace(/https:\/\//gi, 'hxxps[://]')
    .replace(/http:\/\//gi, 'hxxp[://]')
    .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, '$1.$2.$3[.]$4')
    .replace(/\b([a-zA-Z0-9-]+)\.(example|com|net|org|io|ru|cn|xyz|top|info)\b/gi, '$1[.]$2')
    .replace(/@/g, '[@]');
}

function refangText(s: string): string {
  return s
    .replace(/hxxps\[:\/\/\]/gi, 'https://')
    .replace(/hxxp\[:\/\/\]/gi, 'http://')
    .replace(/\[\.\]/g, '.')
    .replace(/\[@\]/g, '@');
}

export function ThreatHuntView() {
  const [tab, setTab] = useState<HuntTab>('logs');
  const [copied, setCopied] = useState<string | null>(null);

  // Bulk log hunter
  const [logInput, setLogInput] = useState(SAMPLE_AUTH_LOG);

  // Email forensics
  const [emailInput, setEmailInput] = useState(SAMPLE_EMAIL_HEADERS);

  // FIM diff
  const [fimBase, setFimBase] = useState(SAMPLE_BASE);
  const [fimCurr, setFimCurr] = useState(SAMPLE_CURR);
  const [fimHashes, setFimHashes] = useState<{ base: string; curr: string } | null>(null);

  // Defang & Regex studio
  const [defangIn, setDefangIn] = useState(
    'C2: https://sync-edge.cobalt-relay.example:4443/api/v2/beacon\nIP: 198.51.100.42\nSender: hr@micros0ft-verify.example\nSHA256: 6757fdbf08ab90c25bdbe9b85962138fb73a9bb58fa100f5ad52ea428806b503'
  );
  const [defangMode, setDefangMode] = useState<'defang' | 'refang'>('defang');
  const [regexPat, setRegexPat] = useState(REGEX_PRESETS[0].pattern);

  // Case export
  const [exportDefang, setExportDefang] = useState(true);

  const copy = (id: string, val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopied(id);
    setTimeout(() => setCopied(null), 1500);
  };

  // Bulk log analysis
  const logStats = useMemo(() => {
    const lines = logInput.split(/\r?\n/).filter((l) => l.trim());
    const iocs = extractIocs(logInput);
    const ipCounts = new Map<string, number>();
    let failedAuth = 0;
    let webAttacks = 0;
    const attackHits: Array<{ line: number; tag: string; sample: string }> = [];

    lines.forEach((line, idx) => {
      const ips = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
      ips.forEach((ip) => ipCounts.set(ip, (ipCounts.get(ip) ?? 0) + 1));

      if (/failed password|invalid user|authentication failure|\b401\b|\b403\b/i.test(line)) {
        failedAuth++;
        if (/failed password|invalid user/i.test(line)) {
          attackHits.push({ line: idx + 1, tag: 'AUTH BRUTE-FORCE', sample: line.slice(0, 120) });
        }
      }
      if (/union\s+select|\.\.\/|etc\/passwd|<script>|sqlmap|nikto|nmap|gobuster/i.test(line)) {
        webAttacks++;
        attackHits.push({ line: idx + 1, tag: 'WEB/RECON PROBE', sample: line.slice(0, 120) });
      }
      if (/beacon|c2|vssadmin|powershell.*-enc|svch0st/i.test(line)) {
        attackHits.push({ line: idx + 1, tag: 'MALWARE/C2 CUE', sample: line.slice(0, 120) });
      }
    });

    const topIps = Array.from(ipCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 8);
    return { totalLines: lines.length, failedAuth, webAttacks, topIps, iocs, attackHits };
  }, [logInput]);

  // Email header forensics
  const emailReport = useMemo(() => {
    const getHeader = (name: string) => {
      const m = emailInput.match(new RegExp(`^${name}:\\s*(.+)$`, 'im'));
      return m?.[1]?.trim() ?? '';
    };
    const from = getHeader('From');
    const replyTo = getHeader('Reply-To');
    const returnPath = getHeader('Return-Path');
    const auth = getHeader('Authentication-Results');
    const subject = getHeader('Subject');
    const received = Array.from(emailInput.matchAll(/^Received:\s*(.+)$/gim)).map((m) => m[1].trim());
    const iocs = extractIocs(emailInput);

    const flags: Array<{ sev: 'CRITICAL' | 'HIGH' | 'MEDIUM'; title: string; detail: string }> = [];
    const domainOf = (v: string) => (v.match(/@([a-zA-Z0-9.-]+)/)?.[1] ?? '').toLowerCase();
    const fromDom = domainOf(from);
    const replyDom = domainOf(replyTo);
    const retDom = domainOf(returnPath);

    if (fromDom && replyDom && fromDom !== replyDom) {
      flags.push({ sev: 'HIGH', title: 'From vs. Reply-To Domain Mismatch', detail: `From (${fromDom}) differs from Reply-To (${replyDom}) — classic phishing redirect cue.` });
    }
    if (fromDom && retDom && fromDom !== retDom) {
      flags.push({ sev: 'MEDIUM', title: 'From vs. Return-Path Mismatch', detail: `Return-Path domain (${retDom}) does not align with sender (${fromDom}).` });
    }
    if (/spf=(?:fail|softfail)/i.test(auth)) {
      flags.push({ sev: 'CRITICAL', title: 'SPF Check Failed / Softfailed', detail: 'Originating IP is not authorized to send mail for the claimed domain.' });
    }
    if (/dkim=fail/i.test(auth)) {
      flags.push({ sev: 'CRITICAL', title: 'DKIM Signature Failed', detail: 'Message headers/body may have been forged or tampered in transit.' });
    }
    if (/dmarc=fail/i.test(auth)) {
      flags.push({ sev: 'HIGH', title: 'DMARC Failed (No Reject Enforcement)', detail: 'Sender failed DMARC alignment; enforce p=reject/quarantine policy.' });
    }
    if (/micros0ft|paypa1|rnicrosoft|urgent|verify/i.test(from + ' ' + subject)) {
      flags.push({ sev: 'HIGH', title: 'Lookalike / Urgency Phishing Indicator', detail: 'Sender/subject contains homoglyph or high-pressure lure phrasing.' });
    }
    if (/\.pdf\.lnk|\.docm|\.iso|\.zip/i.test(subject)) {
      flags.push({ sev: 'CRITICAL', title: 'Risky Lure Filename in Subject', detail: 'Attachment hint matches common initial-access dropper lures.' });
    }
    return { from, replyTo, returnPath, subject, auth, received, flags, iocs };
  }, [emailInput]);

  // Line diff for FIM
  const fimDiff = useMemo(() => {
    const baseLines = fimBase.split(/\r?\n/);
    const currLines = fimCurr.split(/\r?\n/);
    const baseSet = new Set(baseLines);
    const currSet = new Set(currLines);
    const removed = baseLines.filter((l) => l.trim() && !currSet.has(l));
    const added = currLines.filter((l) => l.trim() && !baseSet.has(l));
    const riskAlerts = added.filter((l) =>
      /permitrootlogin\s+yes|passwordauthentication\s+yes|\/tmp\/|chmod\s+777|curl\s+|wget\s+|nc\s+-e/i.test(l)
    );
    return { removed, added, riskAlerts, changed: removed.length > 0 || added.length > 0 };
  }, [fimBase, fimCurr]);

  const computeFimHashes = async () => {
    const [base, curr] = await Promise.all([sha256Hex(fimBase), sha256Hex(fimCurr)]);
    setFimHashes({ base, curr });
  };

  // Defang & regex matches
  const defangOut = useMemo(
    () => (defangMode === 'defang' ? defangText(defangIn) : refangText(defangIn)),
    [defangIn, defangMode]
  );

  const regexMatches = useMemo(() => {
    try {
      const rx = new RegExp(regexPat, 'g');
      return Array.from(new Set(defangIn.match(rx) ?? [])).slice(0, 40);
    } catch {
      return ['[Invalid regex pattern]'];
    }
  }, [regexPat, defangIn]);

  // Case bundle export
  const caseMarkdown = useMemo(() => {
    const fmt = (s: string) => (exportDefang ? defangText(s) : s);
    return `# INC-2026-0419 Forensic Case Bundle (Operation Quiet Ledger)
Generated: ${new Date().toISOString()}
Export Mode: ${exportDefang ? 'DEFANGED (Safe for tickets/email)' : 'RAW IOCs'}

## Primary Confirmed Indicators
- C2 Domain: ${fmt('sync-edge.cobalt-relay.example')}
- C2 Endpoint: ${fmt('https://sync-edge.cobalt-relay.example:4443/api/v2/beacon')}
- C2 IP: ${fmt('198.51.100.42:4443')} (Staging: ${fmt('203.0.113.77:8443')})
- Malicious Process: svch0st_upd.exe (PID 4812)
- Persistence: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync

## Kill-Chain Summary (${KILL_CHAIN_STAGES.length} Stages, ${SIEM_LOGS.length} Telemetry Events)
${KILL_CHAIN_STAGES.map((s) => `- **${s.phase}** (${s.mitre}) — Blue Status: \`${s.blueStatus}\` | Gap: ${s.telemetryGap}`).join('\n')}

## Chain-of-Custody Artifact Hashes
${DISK_ARTIFACTS.map((a) => `- \`${a.path}\` — ${a.status} | \`${a.sha256}\``).join('\n')}
`;
  }, [exportDefang]);

  const downloadFile = (name: string, content: string, mime = 'text/markdown') => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Radar size={21} className="text-emerald" />
            Threat Hunt, Email Forensics &amp; FIM Integrity Suite
          </h1>
          <p className="view-subtitle">
            100% legal, client-side forensic engines: bulk log anomaly hunting, email header spoofing analysis, SHA-256 config diffing, IOC defang/regex studio &amp; case export.
          </p>
        </div>
      </div>

      <div className="tab-strip">
        <button className={`tab-btn ${tab === 'logs' ? 'active-emerald' : ''}`} onClick={() => setTab('logs')}><Radar size={13} /> Bulk Log Hunter</button>
        <button className={`tab-btn ${tab === 'email' ? 'active-coral' : ''}`} onClick={() => setTab('email')}><MailWarning size={13} /> Email Forensics</button>
        <button className={`tab-btn ${tab === 'fim' ? 'active' : ''}`} onClick={() => setTab('fim')}><FileDiff size={13} /> FIM Config Diff</button>
        <button className={`tab-btn ${tab === 'defang' ? 'active-amber' : ''}`} onClick={() => setTab('defang')}><SearchCode size={13} /> Defang &amp; Regex</button>
        <button className={`tab-btn ${tab === 'export' ? 'active' : ''}`} onClick={() => setTab('export')}><Download size={13} /> Case Export</button>
      </div>

      {tab === 'logs' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card col">
            <label className="mono text-muted" style={{ fontSize: 12 }}>PASTE REAL SSH / NGINX / APACHE / SYSMON / APP LOGS (RUNS LOCALLY)</label>
            <textarea className="textarea" rows={7} value={logInput} onChange={(e) => setLogInput(e.target.value)} />
          </div>
          <div className="kpi-grid">
            <div className="kpi-card"><div className="kpi-label">Lines Analyzed</div><div className="kpi-value text-cyan">{logStats.totalLines}</div></div>
            <div className="kpi-card"><div className="kpi-label">Auth Failure / 401-403</div><div className="kpi-value text-amber">{logStats.failedAuth}</div></div>
            <div className="kpi-card"><div className="kpi-label">Web / Recon Probes</div><div className="kpi-value text-crimson">{logStats.webAttacks}</div></div>
            <div className="kpi-card"><div className="kpi-label">Unique IPs / Hashes</div><div className="kpi-value text-emerald">{logStats.iocs.ips.length} / {logStats.iocs.hashes.length}</div></div>
          </div>
          <div className="grid-2">
            <div className="card col">
              <div className="card-title">Flagged Suspicious Lines ({logStats.attackHits.length})</div>
              {logStats.attackHits.length === 0 ? (
                <div className="alert-banner success">No brute-force, traversal, SQLi, scanner, or C2 cues matched.</div>
              ) : logStats.attackHits.map((h, i) => (
                <div key={i} style={{ padding: 8, borderRadius: 6, border: '1px solid var(--border-subtle)', background: 'var(--v2-inset)', fontSize: 12 }}>
                  <span className="badge badge-critical">{h.tag}</span>
                  <span className="mono text-muted" style={{ marginLeft: 8 }}>L{h.line}</span>
                  <div className="mono text-secondary" style={{ marginTop: 4, wordBreak: 'break-all' }}>{h.sample}</div>
                </div>
              ))}
            </div>
            <div className="card col">
              <div className="card-title">Top Talker IPs &amp; Extracted IOCs</div>
              {logStats.topIps.map(([ip, cnt]) => (
                <div key={ip} className="flex-between" style={{ borderBottom: '1px solid var(--border-subtle)', paddingBottom: 4 }}>
                  <span className="mono text-cyan">{ip}</span>
                  <span className={`badge ${cnt >= 4 ? 'badge-critical' : 'badge-medium'}`}>{cnt} hits</span>
                </div>
              ))}
              <div className="flex-row" style={{ marginTop: 6 }}>
                {logStats.iocs.domains.map((d) => <span key={d} className="badge badge-high">{d}</span>)}
                {logStats.iocs.hashes.map((h) => <span key={h} className="badge badge-cyan">{h.slice(0, 14)}…</span>)}
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'email' && (
        <div className="grid-2">
          <div className="card col">
            <label className="mono text-muted" style={{ fontSize: 12 }}>RAW EMAIL HEADERS (.EML / SMTP)</label>
            <textarea className="textarea" rows={11} value={emailInput} onChange={(e) => setEmailInput(e.target.value)} />
          </div>
          <div className="card col">
            <div className="flex-between">
              <span className="card-title" style={{ margin: 0 }}>Spoofing &amp; Auth Forensics</span>
              <span className={`badge ${emailReport.flags.length >= 2 ? 'badge-critical' : emailReport.flags.length ? 'badge-medium' : 'badge-ok'}`}>
                {emailReport.flags.length} flag(s)
              </span>
            </div>
            <div className="mono text-muted" style={{ fontSize: 12 }}>
              Hops: {emailReport.received.length} | From: {emailReport.from || '—'}
            </div>
            {emailReport.flags.map((f, i) => (
              <div key={i} className="alert-banner danger" style={{ padding: 9 }}>
                <AlertTriangle size={14} style={{ flexShrink: 0 }} />
                <div><strong>{f.sev}: {f.title}</strong><br /><span style={{ fontSize: 12 }}>{f.detail}</span></div>
              </div>
            ))}
            {emailReport.flags.length === 0 && (
              <div className="alert-banner success"><ShieldCheck size={14} /> No header alignment or auth anomalies flagged.</div>
            )}
          </div>
        </div>
      )}

      {tab === 'fim' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="grid-2">
            <div className="card col">
              <label className="mono text-muted" style={{ fontSize: 12 }}>TRUSTED BASELINE (e.g. sshd_config / package.json)</label>
              <textarea className="textarea" rows={7} value={fimBase} onChange={(e) => setFimBase(e.target.value)} />
            </div>
            <div className="card col">
              <label className="mono text-muted" style={{ fontSize: 12 }}>CURRENT STATE</label>
              <textarea className="textarea" rows={7} value={fimCurr} onChange={(e) => setFimCurr(e.target.value)} />
            </div>
          </div>
          <div className="card col">
            <div className="flex-between">
              <span className={`badge ${fimDiff.riskAlerts.length ? 'badge-critical' : fimDiff.changed ? 'badge-medium' : 'badge-ok'}`}>
                {fimDiff.riskAlerts.length ? `TAMPER RISK (${fimDiff.riskAlerts.length} risky additions)` : fimDiff.changed ? 'DRIFT DETECTED' : 'INTEGRITY MATCH'}
              </span>
              <button className="btn btn-cyan btn-sm" onClick={computeFimHashes}>Compute SHA-256 Pair</button>
            </div>
            {fimHashes && (
              <pre className="code-block" style={{ fontSize: 12 }}>
                {`BASELINE SHA-256: ${fimHashes.base}\nCURRENT  SHA-256: ${fimHashes.curr}\nMATCH: ${fimHashes.base === fimHashes.curr ? 'YES' : 'NO (MODIFIED)'}`}
              </pre>
            )}
            <pre className="code-block" style={{ fontSize: 12 }}>
              {[
                ...fimDiff.removed.map((l) => `- ${l}`),
                ...fimDiff.added.map((l) => `+ ${l}`),
                !fimDiff.changed ? 'No differences detected.' : '',
              ].filter(Boolean).join('\n')}
            </pre>
          </div>
        </div>
      )}

      {tab === 'defang' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="grid-2">
            <div className="card col">
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>Raw IOC / Text Input</span>
                <div className="flex-row">
                  <button className={`btn btn-sm ${defangMode === 'defang' ? 'btn-emerald' : ''}`} onClick={() => setDefangMode('defang')}>Defang</button>
                  <button className={`btn btn-sm ${defangMode === 'refang' ? 'btn-amber' : ''}`} onClick={() => setDefangMode('refang')}>Refang</button>
                </div>
              </div>
              <textarea className="textarea" rows={6} value={defangIn} onChange={(e) => setDefangIn(e.target.value)} />
            </div>
            <div className="card col">
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>{defangMode === 'defang' ? 'Safe Shareable Output' : 'Restored IOC Output'}</span>
                <button className="btn btn-sm" onClick={() => copy('defang', defangOut)}>
                  {copied === 'defang' ? <Check size={12} /> : <Copy size={12} />} Copy
                </button>
              </div>
              <textarea className="textarea" rows={6} readOnly value={defangOut} style={{ color: 'var(--emerald)' }} />
            </div>
          </div>
          <div className="card col">
            <div className="toolbar">
              {REGEX_PRESETS.map((p) => (
                <button key={p.label} className="btn btn-sm" onClick={() => setRegexPat(p.pattern)}>{p.label}</button>
              ))}
            </div>
            <input className="input mono" value={regexPat} onChange={(e) => setRegexPat(e.target.value)} />
            <div className="flex-row">
              {regexMatches.map((m, i) => <span key={i} className="badge badge-cyan">{m}</span>)}
              {regexMatches.length === 0 && <span className="text-muted" style={{ fontSize: 12 }}>No matches in input.</span>}
            </div>
          </div>
        </div>
      )}

      {tab === 'export' && (
        <div className="card col">
          <div className="flex-between">
            <label className="flex-row" style={{ fontSize: 12.5, cursor: 'pointer' }}>
              <input type="checkbox" checked={exportDefang} onChange={(e) => setExportDefang(e.target.checked)} />
              Defang IOCs for safe ticket/email sharing
            </label>
            <div className="flex-row">
              <button className="btn btn-sm" onClick={() => copy('case', caseMarkdown)}>
                {copied === 'case' ? <Check size={12} /> : <Copy size={12} />} Copy Markdown
              </button>
              <button className="btn btn-emerald btn-sm" onClick={() => downloadFile('INC-2026-0419-case-bundle.md', caseMarkdown)}>
                <Download size={12} /> Download .md
              </button>
            </div>
          </div>
          <pre className="code-block" style={{ maxHeight: 380, color: 'var(--cyan)' }}>{caseMarkdown}</pre>
        </div>
      )}
    </div>
  );
}
