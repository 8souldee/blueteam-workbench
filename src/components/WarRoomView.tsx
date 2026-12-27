import { useMemo, useState } from 'react';
import {
  Flame,
  ShieldCheck,
  CheckCircle2,
  Circle,
  Copy,
  Check,
  Globe2,
  ClipboardList,
} from 'lucide-react';

type WrTab = 'runbook' | 'compliance' | 'hygiene';
type ControlState = 'IMPLEMENTED' | 'PARTIAL' | 'MISSING';

interface RunbookStep {
  id: string;
  phase: 'T+0m Triage' | 'T+15m Contain' | 'T+1h Eradicate' | 'T+4h Recover' | 'Post-Incident';
  owner: string;
  task: string;
  done: boolean;
}

interface ComplianceControl {
  id: string;
  framework: 'NIST CSF 2.0' | 'CIS v8' | 'SOC 2' | 'ISO 27001' | 'CERT-In (India)';
  code: string;
  title: string;
  impact: string;
  state: ControlState;
}

const INITIAL_RUNBOOK: RunbookStep[] = [
  { id: 'r1', phase: 'T+0m Triage', owner: 'SOC Lead', task: 'Confirm scope, declare incident severity (SEV-1/2), open war-room bridge', done: true },
  { id: 'r2', phase: 'T+0m Triage', owner: 'DFIR', task: 'Preserve volatile RAM & triage logs BEFORE rebooting or killing PID', done: true },
  { id: 'r3', phase: 'T+15m Contain', owner: 'EDR / NetOps', task: 'Quarantine compromised host (FIN-WKS-042) & block C2 IP/domain at FW/DNS', done: false },
  { id: 'r4', phase: 'T+15m Contain', owner: 'IAM / Cloud', task: 'Revoke all active OAuth refresh tokens, reset affected user/service creds', done: false },
  { id: 'r5', phase: 'T+1h Eradicate', owner: 'DFIR', task: 'Remove persistence (HKCU Run key + scheduled task) & sweep fleet with YARA/Sigma', done: false },
  { id: 'r6', phase: 'T+1h Eradicate', owner: 'Legal / Comms', task: 'Assess statutory notification windows (e.g., CERT-In 6-hr clock in India / GDPR 72h)', done: false },
  { id: 'r7', phase: 'T+4h Recover', owner: 'Infra Lead', task: 'Rebuild host from known-good image & restore validated offline immutable backups', done: false },
  { id: 'r8', phase: 'Post-Incident', owner: 'All Teams', task: 'Run blameless retrospective, close telemetry gaps (PS 4104, cloud streaming), update rules', done: false },
];

const INITIAL_CONTROLS: ComplianceControl[] = [
  { id: 'k1', framework: 'NIST CSF 2.0', code: 'DE.CM-01', title: 'Real-time network & cloud audit monitoring (<60s)', impact: 'Eliminates 14-min OAuth blind spot', state: 'MISSING' },
  { id: 'k2', framework: 'NIST CSF 2.0', code: 'PR.AA-03', title: 'Phishing-resistant MFA (Passkeys / FIDO2)', impact: 'Blocks credential replay & MFA fatigue', state: 'PARTIAL' },
  { id: 'k3', framework: 'CIS v8', code: 'CIS 8.5', title: 'Detailed command-line & PowerShell 4104 logging', impact: 'Exposes encoded download cradles', state: 'MISSING' },
  { id: 'k4', framework: 'CIS v8', code: 'CIS 11.3', title: 'Immutable offline 3-2-1 backups + restore drills', impact: 'Defeats ransomware extortion', state: 'PARTIAL' },
  { id: 'k5', framework: 'SOC 2', code: 'CC7.2', title: 'Automated SIEM correlation & anomaly alerting', impact: 'Reduces MTTD from days to minutes', state: 'PARTIAL' },
  { id: 'k6', framework: 'SOC 2', code: 'CC6.1', title: 'Least-privilege RBAC & secret vaulting', impact: 'Stops leaked key blast radius', state: 'IMPLEMENTED' },
  { id: 'k7', framework: 'ISO 27001', code: 'A.8.20', title: 'Network segmentation & egress port allowlisting', impact: 'Blocks reverse C2 TCP/4443 & SMB spread', state: 'MISSING' },
  { id: 'k8', framework: 'ISO 27001', code: 'A.5.24', title: 'Tested incident response playbooks & chain of custody', impact: 'Cuts containment time & errors', state: 'PARTIAL' },
  { id: 'k9', framework: 'CERT-In (India)', code: 'DIR-6H', title: '6-hour cyber incident reporting readiness & contact list', impact: 'Meets India CERT-In directions (if applicable)', state: 'PARTIAL' },
  { id: 'k10', framework: 'CERT-In (India)', code: 'DIR-LOG', title: 'Rolling 180-day ICT log retention & NTP time sync', impact: 'Preserves forensic timeline integrity', state: 'IMPLEMENTED' },
];

const HYGIENE_ITEMS = [
  { id: 'h1', area: 'Accounts', text: 'Enable Passkeys or hardware security keys on email, GitHub, bank & cloud accounts' },
  { id: 'h2', area: 'Passwords', text: 'Use a dedicated password manager with unique 16+ char passwords everywhere' },
  { id: 'h3', area: 'Backups', text: 'Keep 3-2-1 backups with at least 1 offline/immutable copy tested monthly' },
  { id: 'h4', area: 'Network', text: 'Disable WPS/UPnP on home router, update firmware, use DNS filtering (Quad9/NextDNS)' },
  { id: 'h5', area: 'Devices', text: 'Enable full-disk encryption (BitLocker/FileVault/LUKS) + auto OS security patches' },
  { id: 'h6', area: 'Code / Dev', text: 'Enable secret-scanning & 2FA on GitHub, pin dependencies, avoid blind `curl | sh`' },
  { id: 'h7', area: 'Privacy', text: 'Review active OAuth/connected apps quarterly and revoke unused permissions' },
  { id: 'h8', area: 'Scams', text: 'Never trust urgent payment/OTP links — verify via official channel & inspect headers' },
];

export function WarRoomView() {
  const [tab, setTab] = useState<WrTab>('runbook');
  const [runbook, setRunbook] = useState(INITIAL_RUNBOOK);
  const [controls, setControls] = useState(INITIAL_CONTROLS);
  const [hygiene, setHygiene] = useState<Record<string, boolean>>({});
  const [copiedSitrep, setCopiedSitrep] = useState(false);

  const toggleStep = (id: string) => {
    setRunbook((p) => p.map((s) => (s.id === id ? { ...s, done: !s.done } : s)));
  };

  const cycleControl = (id: string) => {
    const order: ControlState[] = ['MISSING', 'PARTIAL', 'IMPLEMENTED'];
    setControls((p) =>
      p.map((c) => (c.id === id ? { ...c, state: order[(order.indexOf(c.state) + 1) % order.length] } : c))
    );
  };

  const rbDone = runbook.filter((s) => s.done).length;
  const rbPct = Math.round((rbDone / runbook.length) * 100);

  const readiness = useMemo(() => {
    const score = controls.reduce(
      (sum, c) => sum + (c.state === 'IMPLEMENTED' ? 1 : c.state === 'PARTIAL' ? 0.5 : 0),
      0
    );
    return Math.round((score / controls.length) * 100);
  }, [controls]);

  const byFramework = useMemo(() => {
    const names = Array.from(new Set(controls.map((c) => c.framework)));
    return names.map((fw) => {
      const list = controls.filter((c) => c.framework === fw);
      const pts = list.reduce((s, c) => s + (c.state === 'IMPLEMENTED' ? 1 : c.state === 'PARTIAL' ? 0.5 : 0), 0);
      return { name: fw, pct: Math.round((pts / list.length) * 100), count: list.length };
    });
  }, [controls]);

  const hygieneDone = HYGIENE_ITEMS.filter((h) => hygiene[h.id]).length;

  const copySitrep = () => {
    const pending = runbook.filter((r) => !r.done).map((r) => `- [ ] (${r.phase} · ${r.owner}) ${r.task}`).join('\n');
    const txt = `SITREP — INC-2026-0419 War-Room Update
Time: ${new Date().toISOString()}
Runbook Progress: ${rbDone}/${runbook.length} (${rbPct}%)
Compliance Readiness: ${readiness}%
Remaining Actions:
${pending || '- All runbook tasks complete!'}`;
    navigator.clipboard?.writeText(txt).catch(() => {});
    setCopiedSitrep(true);
    setTimeout(() => setCopiedSitrep(false), 1600);
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Flame size={21} className="text-coral" />
            Crisis War-Room, Compliance &amp; Hygiene Hub
          </h1>
          <p className="view-subtitle">
            Golden-hour incident response runbook, live NIST / CIS / SOC 2 / ISO 27001 / CERT-In readiness scorecard, and personal cyber-hygiene protection checklist.
          </p>
        </div>
        <button className="btn btn-cyan btn-sm" onClick={copySitrep}>
          {copiedSitrep ? <Check size={13} /> : <Copy size={13} />}
          {copiedSitrep ? 'SITREP Copied' : 'Copy Executive SITREP'}
        </button>
      </div>

      <div className="tab-strip">
        <button className={`tab-btn ${tab === 'runbook' ? 'active-coral' : ''}`} onClick={() => setTab('runbook')}>
          <Flame size={13} /> IR War-Room ({rbPct}%)
        </button>
        <button className={`tab-btn ${tab === 'compliance' ? 'active' : ''}`} onClick={() => setTab('compliance')}>
          <ClipboardList size={13} /> Compliance ({readiness}%)
        </button>
        <button className={`tab-btn ${tab === 'hygiene' ? 'active-emerald' : ''}`} onClick={() => setTab('hygiene')}>
          <Globe2 size={13} /> Cyber Hygiene ({hygieneDone}/{HYGIENE_ITEMS.length})
        </button>
      </div>

      {tab === 'runbook' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card">
            <div className="flex-between" style={{ marginBottom: 6 }}>
              <span className="card-title" style={{ margin: 0 }}>Golden-Hour Containment Progress</span>
              <span className="mono text-emerald" style={{ fontSize: 12 }}>{rbDone}/{runbook.length} completed ({rbPct}%)</span>
            </div>
            <div className="progress-track"><div className="progress-fill" style={{ width: `${rbPct}%` }} /></div>
          </div>

          <div className="col" style={{ gap: 8 }}>
            {runbook.map((step) => (
              <button
                key={step.id}
                className="card"
                onClick={() => toggleStep(step.id)}
                style={{
                  textAlign: 'left',
                  padding: '12px 14px',
                  borderColor: step.done ? 'var(--emerald-border)' : 'var(--border-subtle)',
                  background: step.done ? 'rgba(0,230,118,0.05)' : 'var(--bg-surface)',
                }}
              >
                <div className="flex-between">
                  <div className="flex-row" style={{ flexWrap: 'nowrap' }}>
                    {step.done ? <CheckCircle2 size={16} className="text-emerald" /> : <Circle size={16} className="text-muted" />}
                    <span style={{ fontSize: 13, fontWeight: 600, color: step.done ? 'var(--emerald)' : 'var(--text-primary)' }}>
                      {step.task}
                    </span>
                  </div>
                  <div className="flex-row">
                    <span className="badge badge-cyan" style={{ fontSize: 10 }}>{step.phase}</span>
                    <span className="badge" style={{ fontSize: 10 }}>{step.owner}</span>
                  </div>
                </div>
              </button>
            ))}
          </div>

          <div className="card col" style={{ gap: 6 }}>
            <span className="card-title" style={{ margin: 0 }}>Create Structured Case Folder in 1 Second</span>
            <pre className="code-block" style={{ color: 'var(--emerald)', fontSize: 11.5 }}>
              python3 backend/ir_runbook.py INC-2026-0419 /tmp/ir-cases
            </pre>
          </div>
        </div>
      )}

      {tab === 'compliance' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="kpi-grid">
            {byFramework.slice(0, 4).map((fw) => (
              <div key={fw.name} className="kpi-card">
                <div className="kpi-label"><span>{fw.name}</span></div>
                <div className="kpi-value" style={{ color: fw.pct >= 75 ? 'var(--emerald)' : fw.pct >= 45 ? 'var(--amber)' : 'var(--crimson)' }}>
                  {fw.pct}%
                </div>
                <div className="meter">
                  <span style={{ width: `${fw.pct}%`, background: fw.pct >= 75 ? 'var(--emerald)' : fw.pct >= 45 ? 'var(--amber)' : 'var(--crimson)' }} />
                </div>
              </div>
            ))}
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>Framework / Code</th><th>Control</th><th>Why It Matters</th><th>Status (Click)</th></tr></thead>
              <tbody>
                {controls.map((c) => (
                  <tr key={c.id} className={c.state === 'MISSING' ? 'row-alert' : ''}>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      <div style={{ color: 'var(--text-primary)', fontWeight: 700 }}>{c.code}</div>
                      <div className="text-muted" style={{ fontSize: 10.5 }}>{c.framework}</div>
                    </td>
                    <td style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{c.title}</td>
                    <td>{c.impact}</td>
                    <td>
                      <button
                        className={`badge ${c.state === 'IMPLEMENTED' ? 'badge-ok' : c.state === 'PARTIAL' ? 'badge-medium' : 'badge-critical'}`}
                        style={{ cursor: 'pointer', padding: '4px 10px' }}
                        onClick={() => cycleControl(c.id)}
                      >
                        {c.state}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'hygiene' && (
        <div className="col" style={{ gap: 10 }}>
          <div className="alert-banner success">
            <ShieldCheck size={16} style={{ flexShrink: 0 }} />
            <span>
              The strongest cybersecurity tool also protects its operator. Check off each essential personal &amp; home-lab safeguard ({hygieneDone}/{HYGIENE_ITEMS.length}).
            </span>
          </div>
          {HYGIENE_ITEMS.map((item) => {
            const checked = Boolean(hygiene[item.id]);
            return (
              <button
                key={item.id}
                className="card"
                onClick={() => setHygiene((p) => ({ ...p, [item.id]: !p[item.id] }))}
                style={{
                  textAlign: 'left',
                  padding: '12px 14px',
                  borderColor: checked ? 'var(--emerald-border)' : 'var(--border-subtle)',
                  background: checked ? 'rgba(0,230,118,0.05)' : 'var(--bg-surface)',
                }}
              >
                <div className="flex-between">
                  <div className="flex-row" style={{ flexWrap: 'nowrap' }}>
                    {checked ? <CheckCircle2 size={16} className="text-emerald" /> : <Circle size={16} className="text-muted" />}
                    <span style={{ fontSize: 13, color: checked ? 'var(--emerald)' : 'var(--text-primary)' }}>{item.text}</span>
                  </div>
                  <span className="badge badge-cyan" style={{ fontSize: 10 }}>{item.area}</span>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
