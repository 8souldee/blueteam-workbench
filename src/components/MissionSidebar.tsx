import { useState } from 'react';
import { CheckCircle2, Circle, HelpCircle, Target, X, RotateCcw, ShieldCheck, Copy, Check } from 'lucide-react';
import { MISSION_OBJECTIVES } from '../data/missionConfig';

interface MissionSidebarProps {
  open: boolean;
  onClose: () => void;
  solved: Record<string, boolean>;
  values: Record<string, string>;
  onChangeValue: (id: string, value: string) => void;
  onSubmitObjective: (id: string) => { ok: boolean; msg: string };
  onReset: () => void;
}

export function MissionSidebar({
  open,
  onClose,
  solved,
  values,
  onChangeValue,
  onSubmitObjective,
  onReset,
}: MissionSidebarProps) {
  const [hintsOpen, setHintsOpen] = useState<Record<string, boolean>>({});
  const [feedback, setFeedback] = useState<Record<string, { ok: boolean; msg: string }>>({});
  const [copiedReport, setCopiedReport] = useState(false);

  const solvedCount = MISSION_OBJECTIVES.filter((m) => solved[m.id]).length;
  const allSolved = solvedCount === MISSION_OBJECTIVES.length;
  const pct = Math.round((solvedCount / MISSION_OBJECTIVES.length) * 100);

  const handleSubmit = (id: string) => {
    const res = onSubmitObjective(id);
    setFeedback((prev) => ({ ...prev, [id]: res }));
  };

  const copyClosureReport = () => {
    const text = `INCIDENT CLOSURE REPORT — INC-2026-0419 (Operation Quiet Ledger)
Status: CONTAINED & VERIFIED
Malware Family: Quasar / DarkLedger-RAT (MSIL)
Compromised Host: FIN-WKS-042 (10.14.22.105) | User: m.patel
1. Decoded C2 Domain: sync-edge.cobalt-relay.example (198.51.100.42:4443, XOR 0x5A)
2. Malicious Process: svch0st_upd.exe (PID 4812)
3. Persistence Artifact: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync
Recommended Containment: Isolate host, revoke M365 refresh tokens, sinkhole C2 domain, enable PS 4104 logging & SMB/LDAP signing.`;
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedReport(true);
    setTimeout(() => setCopiedReport(false), 2000);
  };

  return (
    <aside className={`mission-drawer ${open ? '' : 'collapsed'}`} aria-label="Hunt the Incursion Mission">
      <div className="mission-head">
        <div className="flex-row">
          <Target size={16} className="text-cyan" />
          <div>
            <div style={{ fontSize: 13, fontWeight: 700 }}>Hunt Quiz · INC-2026-0419</div>
            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Simulated case answer checker</div>
          </div>
        </div>
        <button className="btn btn-icon btn-sm" onClick={onClose} aria-label="Close mission drawer">
          <X size={15} />
        </button>
      </div>

      <div className="mission-body">
        <div className="card-elevated" style={{ padding: 12 }}>
          <div className="flex-between" style={{ marginBottom: 6 }}>
            <span style={{ fontSize: 11.5, fontWeight: 700, color: allSolved ? 'var(--emerald)' : 'var(--text-secondary)' }}>
              {allSolved ? 'Incident Verified & Closed' : 'Training Puzzle Progress'}
            </span>
            <span className="mono" style={{ fontSize: 12, fontWeight: 700, color: allSolved ? 'var(--emerald)' : 'var(--cyan)' }}>
              {solvedCount}/{MISSION_OBJECTIVES.length} ({pct}%)
            </span>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${pct}%` }} />
          </div>
          <p style={{ margin: '8px 0 0', fontSize: 11.5, color: 'var(--text-secondary)' }}>
            Not a live URL scanner — decode the clues inside SIEM, Wireshark #7, Ghidra &amp; CyberChef for{' '}
            <strong className="mono">FIN-WKS-042</strong>. To analyze your own URL/file, use <strong>Universal Drop-Box</strong>.
          </p>
        </div>

        {allSolved && (
          <div className="alert-banner success" style={{ flexDirection: 'column', gap: 8 }}>
            <div className="flex-row">
              <ShieldCheck size={16} />
              <strong>INC-2026-0419 Successfully Closed</strong>
            </div>
            <span style={{ fontSize: 12 }}>
              All three primary indicators verified. Containment playbook generated: host quarantine, C2 sinkhole,
              Run-key removal, and OAuth token revocation.
            </span>
            <button className="btn btn-emerald btn-sm" onClick={copyClosureReport}>
              {copiedReport ? <Check size={13} /> : <Copy size={13} />}
              {copiedReport ? 'Report Copied' : 'Copy Closure Report'}
            </button>
          </div>
        )}

        {MISSION_OBJECTIVES.map((obj) => {
          const isSolved = Boolean(solved[obj.id]);
          const fb = feedback[obj.id];
          return (
            <div key={obj.id} className={`mission-card ${isSolved ? 'solved' : ''}`}>
              <div className="flex-between">
                <div className="flex-row" style={{ gap: 6 }}>
                  {isSolved ? (
                    <CheckCircle2 size={15} className="text-emerald" />
                  ) : (
                    <Circle size={15} className="text-muted" />
                  )}
                  <span style={{ fontSize: 12.5, fontWeight: 700 }}>{obj.label}</span>
                </div>
                <button
                  className="btn btn-sm"
                  style={{ padding: '2px 7px', fontSize: 10.5 }}
                  onClick={() => setHintsOpen((p) => ({ ...p, [obj.id]: !p[obj.id] }))}
                >
                  <HelpCircle size={11} /> Hint
                </button>
              </div>

              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Source: {obj.sourceTip}</div>

              {hintsOpen[obj.id] && (
                <div
                  style={{
                    fontSize: 11.5,
                    color: 'var(--amber)',
                    background: 'var(--amber-dim)',
                    border: '1px solid var(--amber-border)',
                    borderRadius: 6,
                    padding: '6px 8px',
                  }}
                >
                  {obj.hint}
                </div>
              )}

              {isSolved ? (
                <div className="mono" style={{ fontSize: 11.5, color: 'var(--emerald)', wordBreak: 'break-all' }}>
                  ✓ {obj.canonical}
                </div>
              ) : (
                <>
                  <input
                    id={`mission-input-${obj.id}`}
                    className="input mono"
                    style={{ fontSize: 11.5 }}
                    placeholder={obj.placeholder}
                    value={values[obj.id] ?? ''}
                    onChange={(e) => onChangeValue(obj.id, e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleSubmit(obj.id)}
                  />
                  <button
                    id={`mission-submit-${obj.id}`}
                    className="btn btn-cyan btn-sm"
                    onClick={() => handleSubmit(obj.id)}
                  >
                    Verify Finding
                  </button>
                </>
              )}

              {fb && !isSolved && (
                <div style={{ fontSize: 11.5, color: fb.ok ? 'var(--emerald)' : '#ff6b8b' }}>{fb.msg}</div>
              )}
            </div>
          );
        })}

        <button className="btn btn-sm" onClick={onReset}>
          <RotateCcw size={13} /> Reset Mission Progress
        </button>
      </div>
    </aside>
  );
}
