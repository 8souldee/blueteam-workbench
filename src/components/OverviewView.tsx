import { ArrowRight, AlertTriangle, ShieldAlert, Microscope, FileSearch, Terminal, Network, Database, GitCompare, ShieldCheck, Sparkles } from 'lucide-react';
import { KILL_CHAIN_STAGES, SIEM_LOGS } from '../data/incidentData';
import type { ViewId } from './SidebarNav';

interface OverviewViewProps {
  solvedCount: number;
  onNavigate: (view: ViewId) => void;
  onOpenMission: () => void;
}

export function OverviewView({ solvedCount, onNavigate, onOpenMission }: OverviewViewProps) {
  const critCount = SIEM_LOGS.filter((l) => l.severity === 'CRITICAL').length;
  const blindSpots = KILL_CHAIN_STAGES.filter((s) => s.blueStatus === 'BLIND SPOT').length;

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <ShieldAlert size={22} className="text-crimson" />
            Operation Quiet Ledger — SOC Command Deck
          </h1>
          <p className="view-subtitle">
            Investigate a live Quasar/DarkLedger-RAT intrusion across 5 telemetry feeds, PCAP captures, memory dumps,
            decompiled code, and real defensive triage utilities.
          </p>
        </div>
        <div className="flex-row">
          <button className="btn btn-cyan" onClick={() => onNavigate('ai')}>
            <Sparkles size={14} /> Sentinel AI Engine
          </button>
          <button className="btn btn-emerald" onClick={() => onNavigate('triage')}>
            <FileSearch size={14} /> Drop File / URL
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Critical Telemetry</span>
            <span className="badge badge-critical">LIVE</span>
          </div>
          <div className="kpi-value text-crimson">{critCount}</div>
          <div className="kpi-meta">{SIEM_LOGS.length} events across 5 SOC sources</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Kill-Chain Blind Spots</span>
            <span className="badge badge-medium">GAP</span>
          </div>
          <div className="kpi-value text-amber">{blindSpots} / 5</div>
          <div className="kpi-meta">TLS 4443 beacon &amp; 14m cloud lag</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Security Posture Score</span>
            <span className="badge badge-high">POOR</span>
          </div>
          <div className="kpi-value text-coral">38<span style={{ fontSize: 14, color: 'var(--text-muted)' }}>/100</span></div>
          <div className="kpi-meta">4 high-leverage controls missing</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Hunt Mission Status</span>
            <span className={`badge ${solvedCount === 3 ? 'badge-ok' : 'badge-cyan'}`}>
              {solvedCount === 3 ? 'CLOSED' : 'ACTIVE'}
            </span>
          </div>
          <div className="kpi-value text-emerald">{solvedCount} / 3</div>
          <div className="kpi-meta">
            <button
              className="btn btn-sm"
              style={{ padding: '2px 7px', marginTop: 2, fontSize: 11 }}
              onClick={onOpenMission}
            >
              Open Objectives <ArrowRight size={11} />
            </button>
          </div>
        </div>
      </div>

      <div className="alert-banner warn">
        <AlertTriangle size={17} style={{ flexShrink: 0, marginTop: 1 }} />
        <div>
          <strong>Why Automated Alerts Missed It:</strong> FW-EDGE-01 blocked legacy RAT fallback port{' '}
          <span className="mono">TCP/6667</span> and marked the event contained — while{' '}
          <span className="mono">svch0st_upd.exe</span> silently pivoted to <span className="mono">TCP/4443</span>,
          emitted Base64 payloads into unstructured custom logs, and lagged cloud audit APIs masked OAuth token replay by{' '}
          <strong>14 minutes</strong>. Manual correlation is required.
        </div>
      </div>

      <div className="grid-3">
        <button className="card" style={{ textAlign: 'left', cursor: 'pointer' }} onClick={() => onNavigate('killchain')}>
          <div className="card-title text-crimson">
            <GitCompare size={16} /> 1. Red vs. Blue Comparator
          </div>
          <p className="view-subtitle" style={{ margin: 0 }}>
            Side-by-side scripted attack path vs. noisy real-time Blue Team visibility and blind spots.
          </p>
        </button>

        <button className="card" style={{ textAlign: 'left', cursor: 'pointer' }} onClick={() => onNavigate('siem')}>
          <div className="card-title text-cyan">
            <Database size={16} /> 2. Multi-Source SIEM Console
          </div>
          <p className="view-subtitle" style={{ margin: 0 }}>
            Splunk/Sentinel/ELK-style filter across 5 feeds plus live Python ETL toggle to parse raw app logs.
          </p>
        </button>

        <button className="card" style={{ textAlign: 'left', cursor: 'pointer' }} onClick={() => onNavigate('dfir')}>
          <div className="card-title text-amber">
            <Microscope size={16} /> 3. DFIR &amp; Malware Lab
          </div>
          <p className="view-subtitle" style={{ margin: 0 }}>
            Working CyberChef (Base64/Hex/XOR/strings), Wireshark Hex dump, FTK/Autopsy, VT, ANY.RUN &amp; Ghidra.
          </p>
        </button>

        <button className="card" style={{ textAlign: 'left', cursor: 'pointer' }} onClick={() => onNavigate('triage')}>
          <div className="card-title text-emerald">
            <FileSearch size={16} /> 4. Universal Drop-Box Triage
          </div>
          <p className="view-subtitle" style={{ margin: 0 }}>
            Drop any real file, URL, or code snippet for offline SHA-256, entropy, secret, malware &amp; gap scoring.
          </p>
        </button>

        <button className="card" style={{ textAlign: 'left', cursor: 'pointer' }} onClick={() => onNavigate('graph')}>
          <div className="card-title text-crimson">
            <Network size={16} /> 5. Attack-Path Exposure Graph
          </div>
          <p className="view-subtitle" style={{ margin: 0 }}>
            Interactive kill-chain node map highlighting the 2 choke points that break the entire intrusion.
          </p>
        </button>

        <button className="card" style={{ textAlign: 'left', cursor: 'pointer' }} onClick={() => onNavigate('deck')}>
          <div className="card-title text-coral">
            <Terminal size={16} /> 6. Nmap / Burp / Kali Deck
          </div>
          <p className="view-subtitle" style={{ margin: 0 }}>
            Simulated Nmap port tables, Burp HTTP Repeater, interactive Kali terminal &amp; OSINT dork builder.
          </p>
        </button>
      </div>

      <div className="card">
        <div className="flex-between" style={{ marginBottom: 10 }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            <ShieldCheck size={16} className="text-emerald" />
            Security Gap Snapshot — &ldquo;What Is Lacking on FIN-WKS-042 &amp; Corp&rdquo;
          </h2>
          <span className="badge badge-medium">Mapped to CIS / OWASP / NIST</span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Priority</th>
                <th>Missing Control / Gap</th>
                <th>Framework</th>
                <th>Concrete Remediation</th>
              </tr>
            </thead>
            <tbody>
              <tr className="row-alert">
                <td><span className="badge badge-critical">P1</span></td>
                <td style={{ color: 'var(--text-primary)', fontWeight: 600 }}>PowerShell Script Block Logging (EID 4104) Disabled</td>
                <td className="mono">MITRE T1059 / CIS 8.5</td>
                <td>Enable Group Policy 4104 logging + Constrained Language Mode across workstations.</td>
              </tr>
              <tr className="row-alert">
                <td><span className="badge badge-critical">P1</span></td>
                <td style={{ color: 'var(--text-primary)', fontWeight: 600 }}>Unrestricted Outbound Egress on TCP/4443</td>
                <td className="mono">NIST PR.AC-5 / CIS 13</td>
                <td>Enforce allowlisted egress proxy + TLS JA3 anomaly profiling &amp; DNS sinkholing.</td>
              </tr>
              <tr className="row-warn">
                <td><span className="badge badge-high">P2</span></td>
                <td style={{ color: 'var(--text-primary)', fontWeight: 600 }}>14-Min Cloud (*aaS) Audit API Ingestion Lag</td>
                <td className="mono">NIST DE.CM-1</td>
                <td>Switch M365/Entra to streaming Event Hub webhooks for sub-minute token anomaly alerts.</td>
              </tr>
              <tr className="row-warn">
                <td><span className="badge badge-medium">P2</span></td>
                <td style={{ color: 'var(--text-primary)', fontWeight: 600 }}>Unparsed Custom Application Logs &amp; Optional SMB/LDAP Signing</td>
                <td className="mono">CIS 4 / AD Hardening</td>
                <td>Deploy NXLog + Python JSON ETL pipeline; enforce SMBv3 &amp; LDAP signing on DC-01.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
