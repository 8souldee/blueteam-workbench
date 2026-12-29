import { useMemo, useState } from 'react';
import { Wrench, Copy, Check, Pin } from 'lucide-react';
import {
  convertTimestamp,
  decodeX509Pem,
  diffTextLines,
  dissectUrl,
  estimateCvssComparison,
  EVENT_ID_REF,
  identifyHash,
  scoreDnsLabel,
  type CvssInput,
} from '../../utils/offlineTools';
import { Badge, Button, Input, Panel, Select, SegmentedControl, Textarea } from '../ui';

type ToolId = 'time' | 'x509' | 'url' | 'dga' | 'eid' | 'cvss' | 'diff' | 'hash';

const SAMPLE_PEM = `-----BEGIN CERTIFICATE-----
MIIBtzCCAV6gAwIBAgIJALxExample0001MA0GCSqGSIb3DQEBCwUAMCMxITAfBgNV
BAMMGHN5bmMtZWRnZS5jb2JhbHQtcmVsYXkuZXhhbXBsZTAeFw0yNjEyMjYwMDAw
MDBaFw0yNzEyMjYwMDAwMDBaMCMxITAfBgNVBAMMGHN5bmMtZWRnZS5jb2JhbHQt
cmVsYXkuZXhhbXBsZTBcMA0GCSqGSIb3DQEBAQUAA0sAMEgCQQC8fakekey00000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000AgMBAAEwDQYJKoZIhvcNAQELBQADQQBExampleSig0000000
0000000000000000000000000000000000000000000000000000000000000000
-----END CERTIFICATE-----`;

export function OfflineForensicLabView({
  onPinEvidence,
}: {
  onPinEvidence: (label: string, kind: string, value: string, mitre?: string) => void;
}) {
  const [tool, setTool] = useState<ToolId>('time');
  const [copied, setCopied] = useState(false);

  const [tsInput, setTsInput] = useState('134112095700000000');
  const [pemInput, setPemInput] = useState('');
  const [urlInput, setUrlInput] = useState('');
  const [dgaInput, setDgaInput] = useState('');
  const [eidQuery, setEidQuery] = useState('');
  const [cvss, setCvss] = useState<CvssInput>({ av: 'N', ac: 'L', pr: 'N', ui: 'P', c: 'H', i: 'H', a: 'H' });
  const [diffL, setDiffL] = useState('AllowUsers admin\nPasswordAuthentication no\nPermitRootLogin no');
  const [diffR, setDiffR] = useState('AllowUsers admin svc_tmp\nPasswordAuthentication yes\nPermitRootLogin no');
  const [hashInput, setHashInput] = useState('');

  const tsRes = useMemo(() => convertTimestamp(tsInput), [tsInput]);
  const pemRes = useMemo(() => decodeX509Pem(pemInput), [pemInput]);
  const urlRes = useMemo(() => dissectUrl(urlInput), [urlInput]);
  const dgaRes = useMemo(() => (dgaInput.trim() ? scoreDnsLabel(dgaInput) : null), [dgaInput]);
  const eidRows = useMemo(() => {
    const q = eidQuery.trim().toLowerCase();
    return EVENT_ID_REF.filter((r) => !q || r.id.includes(q) || r.name.toLowerCase().includes(q) || r.meaning.toLowerCase().includes(q) || r.source.toLowerCase().includes(q));
  }, [eidQuery]);
  const cvssRes = useMemo(() => estimateCvssComparison(cvss), [cvss]);
  const diffRows = useMemo(() => diffTextLines(diffL, diffR), [diffL, diffR]);
  const hashRes = useMemo(() => identifyHash(hashInput), [hashInput]);

  const copy = (text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className="br-page">
      <header className="br-head">
        <div>
          <div className="br-head-meta">
            <Badge tone="defender"><Wrench size={12} aria-hidden="true" /> Offline Forensic Tools</Badge>
            <Badge tone="neutral">Zero Network Requests</Badge>
          </div>
          <h1 className="v2-h1 v2-vt-active-title">8 Offline DFIR &amp; Analysis Utilities</h1>
          <p className="v2-prose" style={{ margin: '6px 0 0', fontSize: 'var(--v2-text-sm)' }}>
            Timestamp converter, X.509 PEM decoder, phishing URL dissector (never fetches), DGA scorer, Windows/Sysmon Event IDs, CVSS 4.0 vs 3.1, text diff, and hash identifier.
          </p>
        </div>
      </header>

      <SegmentedControl<ToolId>
        label="Offline forensic tools"
        value={tool}
        onChange={setTool}
        options={[
          { value: 'time', label: 'Timestamps' },
          { value: 'x509', label: 'X.509 PEM' },
          { value: 'url', label: 'URL Dissector' },
          { value: 'dga', label: 'DNS / DGA' },
          { value: 'eid', label: 'Event IDs' },
          { value: 'cvss', label: 'CVSS 4 vs 3.1' },
          { value: 'diff', label: 'Text Diff' },
          { value: 'hash', label: 'Hash ID' },
        ]}
      />

      {tool === 'time' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">Timestamp Converter</h2>
              <div className="v2-label">Convert between Unix (s/ms), Windows FILETIME, WebKit (µs), ISO UTC, and IST.</div>
            </div>
            <div className="br-btn-group">
              <Button onClick={() => setTsInput('134112095700000000')}>Load sample</Button>
              {tsRes.ok && (
                <>
                  <Button onClick={() => copy(tsRes.isoUtc ?? '')}>{copied ? <Check size={14} /> : <Copy size={14} />} Copy</Button>
                  <Button variant="defender" onClick={() => onPinEvidence('Converted timestamp', 'forensic', tsRes.isoUtc ?? tsInput)}><Pin size={14} /> Pin</Button>
                </>
              )}
            </div>
          </div>
          <Input className="v2-mono" value={tsInput} onChange={(e) => setTsInput(e.target.value)} placeholder="Unix, FILETIME, WebKit, or ISO string" />
          {tsRes.ok ? (
            <div className="v2-kv-list" style={{ marginTop: 12 }}>
              <div className="v2-kv-row"><span className="v2-kv-key">Detected</span><span className="v2-kv-val">{tsRes.detected}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">ISO UTC</span><span className="v2-kv-val">{tsRes.isoUtc}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">India (IST)</span><span className="v2-kv-val">{tsRes.ist}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">Unix (sec)</span><span className="v2-kv-val">{tsRes.unixSec}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">Unix (ms)</span><span className="v2-kv-val">{tsRes.unixMs}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">FILETIME</span><span className="v2-kv-val">{tsRes.filetime}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">WebKit (µs)</span><span className="v2-kv-val">{tsRes.webkit}</span></div>
            </div>
          ) : <div className="v2-label" style={{ marginTop: 10 }}>{tsRes.error}</div>}
        </Panel>
      )}

      {tool === 'x509' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">X.509 PEM Decoder (Offline)</h2>
              <div className="v2-label">Inspect ASN.1 DER certificate envelope, dates, printable fields, and domains locally.</div>
            </div>
            <div className="br-btn-group">
              <Button onClick={() => setPemInput(SAMPLE_PEM)}>Load sample</Button>
              {pemRes.ok && (
                <Button variant="defender" onClick={() => onPinEvidence('X.509 cert', 'cert', pemRes.sans.join(', ') || pemRes.sha256Prefix || 'PEM')}><Pin size={14} /> Pin</Button>
              )}
            </div>
          </div>
          <Textarea rows={6} value={pemInput} onChange={(e) => setPemInput(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----..." />
          {pemRes.ok ? (
            <div className="v2-kv-list" style={{ marginTop: 12 }}>
              <div className="v2-kv-row"><span className="v2-kv-key">Envelope</span><span className="v2-kv-val">{pemRes.version} ({pemRes.byteLength} bytes)</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">Digest Tag</span><span className="v2-kv-val">{pemRes.sha256Prefix}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">Dates</span><span className="v2-kv-val">{pemRes.dates.join('  →  ') || '—'}</span></div>
              <div className="v2-kv-row"><span className="v2-kv-key">Domains</span><span className="v2-kv-val">{pemRes.sans.join(', ') || 'None extracted'}</span></div>
            </div>
          ) : <div className="v2-label" style={{ marginTop: 10 }}>{pemRes.error}</div>}
        </Panel>
      )}

      {tool === 'url' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">URL &amp; Phishing Dissector</h2>
              <div className="v2-label">Defangs and scores suspicious URLs statically — never sends any network request.</div>
            </div>
            <div className="br-btn-group">
              <Button onClick={() => setUrlInput('http://login.verify-account.click/auth?next=https://corp.example')}>Load sample</Button>
              {urlRes.ok && (
                <>
                  <Button onClick={() => copy(urlRes.defanged ?? '')}>{copied ? <Check size={14} /> : <Copy size={14} />} Copy defanged</Button>
                  <Button variant="defender" onClick={() => onPinEvidence('Dissected URL', 'url', urlRes.defanged ?? urlInput, 'T1566.002')}><Pin size={14} /> Pin</Button>
                </>
              )}
            </div>
          </div>
          <Input className="v2-mono" value={urlInput} onChange={(e) => setUrlInput(e.target.value)} placeholder="Paste suspicious URL (never fetched)" />
          {urlRes.ok ? (
            <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <Badge tone={urlRes.riskScore >= 50 ? 'attacker' : urlRes.riskScore >= 20 ? 'warn' : 'ok'}>Risk {urlRes.riskScore}/100</Badge>
                <code className="ui-evidence">{urlRes.defanged}</code>
              </div>
              {urlRes.flags.length > 0 && (
                <ul className="v2-md-list">
                  {urlRes.flags.map((f) => <li key={f}>{f}</li>)}
                </ul>
              )}
            </div>
          ) : <div className="v2-label" style={{ marginTop: 10 }}>{urlRes.error}</div>}
        </Panel>
      )}

      {tool === 'dga' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">DNS Tunneling &amp; DGA Scorer</h2>
              <div className="v2-label">Scores Shannon entropy, label length, digit ratio, and hex-encoding heuristics.</div>
            </div>
            <div className="br-btn-group">
              <Button onClick={() => setDgaInput('a8f91c2e7b4d3f609182736455.c2.example')}>Load sample</Button>
              {dgaRes && (
                <Button variant="defender" onClick={() => onPinEvidence(`DGA score ${dgaRes.score}`, 'domain', dgaRes.domain.replace(/\./g, '[.]'), 'T1568.002')}><Pin size={14} /> Pin</Button>
              )}
            </div>
          </div>
          <Input className="v2-mono" value={dgaInput} onChange={(e) => setDgaInput(e.target.value)} placeholder="subdomain.domain.example" />
          {dgaRes && (
            <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <Badge tone={dgaRes.score >= 60 ? 'attacker' : dgaRes.score >= 30 ? 'warn' : 'ok'}>{dgaRes.verdict} ({dgaRes.score}/100)</Badge>
                <Badge tone="neutral">Entropy: {dgaRes.entropy}</Badge>
                <Badge tone="neutral">Digits: {Math.round(dgaRes.digitRatio * 100)}%</Badge>
              </div>
              {dgaRes.reasons.map((r) => <div key={r} className="v2-label">• {r}</div>)}
            </div>
          )}
        </Panel>
      )}

      {tool === 'eid' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">Windows Event ID &amp; Sysmon Reference</h2>
              <div className="v2-label">Quick SOC hunting lookup for high-value Windows Security, PowerShell, and Sysmon IDs.</div>
            </div>
            <Input value={eidQuery} onChange={(e) => setEidQuery(e.target.value)} placeholder="Filter ID or keyword (e.g. 13, lsass)..." style={{ width: 250 }} />
          </div>
          <div className="br-stream">
            {eidRows.map((r) => (
              <div key={`${r.source}-${r.id}`} className="br-stream-row" style={{ cursor: 'default' }}>
                <span className="v2-mono" style={{ fontSize: 12, fontWeight: 600 }}>EID {r.id}</span>
                <Badge tone={r.source === 'Sysmon' ? 'defender' : r.source === 'PowerShell' ? 'warn' : 'neutral'}>{r.source}</Badge>
                <span style={{ fontSize: 13, fontWeight: 500 }}>{r.name}</span>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 12.5 }}>{r.meaning}</div>
                  <div className="v2-label">Hunt: {r.huntTip}</div>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {tool === 'cvss' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">CVSS 4.0 beside 3.1 Estimator</h2>
              <div className="v2-label">Compare base severity impact across Attack Vector, Complexity, Privileges, and User Interaction.</div>
            </div>
            <Button variant="defender" onClick={() => onPinEvidence('CVSS comparison', 'risk', `3.1: ${cvssRes.cvss31} (${cvssRes.label31}) | 4.0: ${cvssRes.cvss40} (${cvssRes.label40})`)}><Pin size={14} /> Pin</Button>
          </div>
          <div className="br-metrics" style={{ gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', marginBottom: 14 }}>
            <div className="br-metric">
              <span className="v2-label">CVSS 3.1 (Estimated)</span>
              <span className="br-metric-val">{cvssRes.cvss31.toFixed(1)}</span>
              <Badge tone={cvssRes.cvss31 >= 9 ? 'attacker' : cvssRes.cvss31 >= 7 ? 'warn' : 'neutral'}>{cvssRes.label31}</Badge>
            </div>
            <div className="br-metric">
              <span className="v2-label">CVSS 4.0 (Estimated)</span>
              <span className="br-metric-val">{cvssRes.cvss40.toFixed(1)}</span>
              <Badge tone={cvssRes.cvss40 >= 9 ? 'attacker' : cvssRes.cvss40 >= 7 ? 'warn' : 'neutral'}>{cvssRes.label40}</Badge>
            </div>
          </div>
          <div className="br-rule-grid">
            <div className="ui-field"><label className="v2-label">Attack Vector</label><Select value={cvss.av} onChange={(e) => setCvss({ ...cvss, av: e.target.value as CvssInput['av'] })}><option value="N">Network</option><option value="A">Adjacent</option><option value="L">Local</option><option value="P">Physical</option></Select></div>
            <div className="ui-field"><label className="v2-label">User Interaction</label><Select value={cvss.ui} onChange={(e) => setCvss({ ...cvss, ui: e.target.value as CvssInput['ui'] })}><option value="N">None</option><option value="P">Passive (4.0)</option><option value="A">Active</option></Select></div>
            <div className="ui-field"><label className="v2-label">Privileges Required</label><Select value={cvss.pr} onChange={(e) => setCvss({ ...cvss, pr: e.target.value as CvssInput['pr'] })}><option value="N">None</option><option value="L">Low</option><option value="H">High</option></Select></div>
            <div className="ui-field"><label className="v2-label">Confidentiality</label><Select value={cvss.c} onChange={(e) => setCvss({ ...cvss, c: e.target.value as CvssInput['c'] })}><option value="H">High</option><option value="L">Low</option><option value="N">None</option></Select></div>
            <div className="ui-field"><label className="v2-label">Integrity</label><Select value={cvss.i} onChange={(e) => setCvss({ ...cvss, i: e.target.value as CvssInput['i'] })}><option value="H">High</option><option value="L">Low</option><option value="N">None</option></Select></div>
            <div className="ui-field"><label className="v2-label">Availability</label><Select value={cvss.a} onChange={(e) => setCvss({ ...cvss, a: e.target.value as CvssInput['a'] })}><option value="H">High</option><option value="L">Low</option><option value="N">None</option></Select></div>
          </div>
        </Panel>
      )}

      {tool === 'diff' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">Config / Log Text Diff</h2>
              <div className="v2-label">Spot baseline drift in sshd_config, firewall rules, or script snapshots offline.</div>
            </div>
          </div>
          <div className="br-split">
            <Textarea rows={6} value={diffL} onChange={(e) => setDiffL(e.target.value)} aria-label="Original text" />
            <Textarea rows={6} value={diffR} onChange={(e) => setDiffR(e.target.value)} aria-label="Modified text" />
          </div>
          <pre className="v2-raw-box" style={{ marginTop: 12 }}>
            {diffRows.map((d, idx) => (
              <div
                key={idx}
                style={{
                  color: d.type === 'added' ? 'var(--v2-ok)' : d.type === 'removed' ? 'var(--v2-attacker)' : 'var(--v2-text-secondary)',
                }}
              >
                {d.type === 'added' ? '+ ' : d.type === 'removed' ? '- ' : '  '}{d.text}
              </div>
            ))}
          </pre>
        </Panel>
      )}

      {tool === 'hash' && (
        <Panel>
          <div className="ui-panel-head">
            <div>
              <h2 className="v2-h3">Hash Identifier</h2>
              <div className="v2-label">Classify digests and token formats locally by length, charset, and prefix.</div>
            </div>
            <div className="br-btn-group">
              <Button onClick={() => setHashInput('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')}>Load SHA-256</Button>
              {hashRes.length > 0 && (
                <Button variant="defender" onClick={() => onPinEvidence(`Hash (${hashRes[0].type})`, 'hash', hashInput.trim())}><Pin size={14} /> Pin</Button>
              )}
            </div>
          </div>
          <Input className="v2-mono" value={hashInput} onChange={(e) => setHashInput(e.target.value)} placeholder="Paste MD5, SHA-1, SHA-256, SHA-512, bcrypt, Argon2, or JWT" />
          <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 8 }}>
            {hashRes.map((h) => (
              <div key={h.type} className="ui-panel-subtle" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <div>
                  <strong style={{ fontSize: 13 }}>{h.type}</strong>
                  <div className="v2-label">{h.note}</div>
                </div>
                <Badge tone={h.confidence === 'High' ? 'ok' : 'warn'}>{h.confidence}</Badge>
              </div>
            ))}
            {hashInput.trim() && hashRes.length === 0 && <div className="v2-label">No known digest pattern matched.</div>}
          </div>
        </Panel>
      )}
    </div>
  );
}
