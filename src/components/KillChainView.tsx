import { useState } from 'react';
import { GitCompare, ArrowRight, Eye, EyeOff, ShieldAlert, Crosshair } from 'lucide-react';
import { KILL_CHAIN_STAGES } from '../data/incidentData';
import type { ViewId } from '../config/navigation';

interface KillChainViewProps {
  onNavigate: (view: ViewId) => void;
}

export function KillChainView({ onNavigate }: KillChainViewProps) {
  const [mode, setMode] = useState<'split' | 'red' | 'blue'>('split');

  const detected = KILL_CHAIN_STAGES.filter((s) => s.blueStatus === 'DETECTED').length;
  const partial = KILL_CHAIN_STAGES.filter((s) => s.blueStatus === 'PARTIAL').length;
  const blind = KILL_CHAIN_STAGES.filter((s) => s.blueStatus === 'BLIND SPOT').length;

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <GitCompare size={21} className="text-crimson" />
            Red vs. Blue Kill-Chain Comparator
          </h1>
          <p className="view-subtitle">
            Contrast a scripted, point-in-time adversary attack path against noisy, partial Blue Team visibility in real time.
          </p>
        </div>

        <div className="tab-strip" role="tablist">
          <button className={`tab-btn ${mode === 'split' ? 'active' : ''}`} onClick={() => setMode('split')}>
            Split-View
          </button>
          <button className={`tab-btn ${mode === 'red' ? 'active-red' : ''}`} onClick={() => setMode('red')}>
            <Crosshair size={13} /> Red Team Path
          </button>
          <button className={`tab-btn ${mode === 'blue' ? 'active' : ''}`} onClick={() => setMode('blue')}>
            <Eye size={13} /> Blue Team Reality
          </button>
        </div>
      </div>

      <div className="grid-3">
        <div className="kpi-card">
          <div className="kpi-label"><span>Clearly Alerted</span><span className="badge badge-ok">DETECTED</span></div>
          <div className="kpi-value text-emerald">{detected} / 5</div>
          <div className="kpi-meta">Only persistence triggered Sysmon EID 13</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Noisy / Truncated</span><span className="badge badge-medium">PARTIAL</span></div>
          <div className="kpi-value text-amber">{partial} / 5</div>
          <div className="kpi-meta">Buried in thousands of benign events</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Missed Automatically</span><span className="badge badge-critical">BLIND SPOT</span></div>
          <div className="kpi-value text-crimson">{blind} / 5</div>
          <div className="kpi-meta">Required manual pivoting &amp; decoding</div>
        </div>
      </div>

      <div className="col" style={{ gap: 12 }}>
        {KILL_CHAIN_STAGES.map((stage) => {
          const statusClass =
            stage.blueStatus === 'DETECTED'
              ? 'badge-ok'
              : stage.blueStatus === 'PARTIAL'
                ? 'badge-medium'
                : 'badge-critical';

          return (
            <div
              key={stage.id}
              className="kc-stage"
              style={mode !== 'split' ? { gridTemplateColumns: 'minmax(0, 1fr)' } : undefined}
            >
              {(mode === 'split' || mode === 'red') && (
                <div className="kc-side red">
                  <div className="flex-between" style={{ marginBottom: 6 }}>
                    <span className="badge badge-critical">RED TEAM · {stage.phase}</span>
                    <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                      {stage.timestamp} · {stage.mitre}
                    </span>
                  </div>
                  <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--v2-attacker)', marginBottom: 4 }}>
                    {stage.redTitle}
                  </div>
                  <p style={{ margin: '0 0 8px', fontSize: 13, color: 'var(--text-secondary)' }}>
                    {stage.redAction}
                  </p>
                  <div className="flex-between" style={{ fontSize: 12 }}>
                    <span className="mono" style={{ color: 'var(--coral)' }}>Tooling: {stage.redTooling}</span>
                    <span style={{ color: 'var(--text-muted)' }}>{stage.redSuccess}</span>
                  </div>
                </div>
              )}

              {(mode === 'split' || mode === 'blue') && (
                <div className="kc-side blue">
                  <div className="flex-between" style={{ marginBottom: 6 }}>
                    <span className={`badge ${statusClass}`}>
                      {stage.blueStatus === 'BLIND SPOT' ? <EyeOff size={12} /> : <ShieldAlert size={12} />}
                      BLUE · {stage.blueStatus}
                    </span>
                    <button
                      className="btn btn-sm btn-cyan"
                      style={{ padding: '4px 10px', fontSize: 12 }}
                      onClick={() => onNavigate(stage.linkedModule)}
                    >
                      Pivot to {stage.linkedModule.toUpperCase()} <ArrowRight size={12} />
                    </button>
                  </div>
                  <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--cyan)', marginBottom: 4 }}>
                    {stage.blueTitle}
                  </div>
                  <p style={{ margin: '0 0 6px', fontSize: 13, color: 'var(--text-secondary)' }}>
                    {stage.blueReality}
                  </p>
                  <div style={{ fontSize: 12, color: 'var(--amber)', marginBottom: 4 }}>
                    <strong>Telemetry Gap:</strong> {stage.telemetryGap}
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--emerald)' }}>
                    <strong>Analyst Pivot:</strong> {stage.pivotAction}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
