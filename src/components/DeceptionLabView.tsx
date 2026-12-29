import { useMemo, useState } from 'react';
import {
  Eye,
  BellRing,
  GitMerge,
  ShieldAlert,
  Copy,
  Check,
  RefreshCw,
} from 'lucide-react';
import { PCAP_PACKETS, SIEM_LOGS } from '../data/incidentData';

type DecTab = 'correlate' | 'canary' | 'blast';

interface BlastScenario {
  id: string;
  label: string;
  entryRisk: string;
  reachable: string[];
  timeToImpact: string;
  missingGuards: string[];
  containmentCut: string[];
}

const BLAST_SCENARIOS: BlastScenario[] = [
  {
    id: 'm_patel',
    label: 'Workstation User (m.patel)',
    entryRisk: 'Phishing LNK / browser session theft',
    reachable: ['FIN-WKS-042 local files', 'Cached M365 OAuth tokens', '42 Finance SharePoint docs', 'SMB/445 read probe on DC-01'],
    timeToImpact: '~11 minutes',
    missingGuards: ['PowerShell EID 4104 logging', 'Egress TCP/4443 block', 'Real-time cloud audit streaming'],
    containmentCut: ['EDR host quarantine', 'Revoke Entra/M365 refresh tokens', 'Enforce Conditional Access device compliance'],
  },
  {
    id: 'ci_token',
    label: 'CI/CD Pipeline Token',
    entryRisk: 'Poisoned dependency postinstall / leaked workflow secret',
    reachable: ['Build artifact registry', 'Staging container images', 'Cloud deploy IAM role', 'Private repo source code'],
    timeToImpact: '~3 minutes',
    missingGuards: ['Short-lived OIDC federation', 'Pinned SHA dependencies', 'Branch protection + signed commits'],
    containmentCut: ['Rotate CI token immediately', 'Purge tainted artifact tags', 'Enable `--ignore-scripts` & SBOM attestations'],
  },
  {
    id: 'ro_cloud',
    label: 'ReadOnly Cloud Service Role',
    entryRisk: 'Leaked `.env` or misconfigured SSRF metadata access',
    reachable: ['S3/Blob buckets with read ACL', 'IAM role/policy topology', 'Secrets manager metadata (if over-scoped)'],
    timeToImpact: '~6 minutes',
    missingGuards: ['IMDSv2 hop-limit = 1', 'Bucket-level Deny for non-VPC IPs', 'KMS key decryption separation'],
    containmentCut: ['Attach explicit Deny policy to role', 'Force IMDSv2', 'Review CloudTrail read spikes'],
  },
  {
    id: 'dc_admin',
    label: 'Domain Admin Credential',
    entryRisk: 'Kerberoasting / unpatched AD / weak tiering',
    reachable: ['Every joined workstation & server', 'Active Directory GPOs (fleet-wide execution)', 'Backup consoles (if domain-joined)'],
    timeToImpact: '< 90 seconds',
    missingGuards: ['Tier-0 admin separation', 'Offline non-AD backup auth', 'Protected Users group + LDAP/SMB signing'],
    containmentCut: ['Double krbtgt reset (if Golden Ticket suspected)', 'Isolate Tier-0 DCs', 'Verify immutable offline backups'],
  },
];

function makeId(): string {
  return Math.random().toString(16).slice(2, 10).toUpperCase();
}

export function DeceptionLabView() {
  const [tab, setTab] = useState<DecTab>('correlate');
  const [nonce, setNonce] = useState(() => makeId());
  const [webhook, setWebhook] = useState('https://soc-alerts.corp.example/hooks/canary');
  const [decoyPath, setDecoyPath] = useState('/.env.production.bak');
  const [blastId, setBlastId] = useState(BLAST_SCENARIOS[0].id);
  const [appliedCuts, setAppliedCuts] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copy = (k: string, val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopiedKey(k);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  // Real deterministic multi-signal correlation across SIEM_LOGS + PCAP_PACKETS
  const clusters = useMemo(() => {
    const c2Events = [
      ...SIEM_LOGS.filter((l) => /4443|198\.51\.100\.42|cobalt-relay|c3luYy1lZGdl/i.test(l.raw)),
      ...PCAP_PACKETS.filter((p) => p.dst === '198.51.100.42' || p.src === '198.51.100.42').map((p) => ({
        id: `PKT-${p.no}`,
        summary: `[PCAP] ${p.protocol} ${p.info}`,
      })),
    ];
    const hostEvents = SIEM_LOGS.filter((l) => /4812|svch0st_upd|WinTelemetrySync|lsass/i.test(l.raw));
    const cloudEvents = SIEM_LOGS.filter((l) => l.feed === 'cloud' && (l.severity === 'HIGH' || l.severity === 'MEDIUM'));

    return [
      {
        id: 'INC-CLUSTER-01',
        title: 'Active C2 Channel & Obfuscated Beacon',
        confidence: 98,
        severity: 'CRITICAL' as const,
        sharedKey: '198.51.100.42 · TCP/4443 · cobalt-relay.example',
        evidenceCount: c2Events.length,
        sources: ['FW/NetFlow', 'DNS', 'Raw App Log', 'RAM netscan', 'PCAP'],
        verdict: 'Confirmed multi-source C2 beacon bypassing FW-EDGE-01 after legacy port 6667 block.',
        items: c2Events.slice(0, 6).map((e) => `${e.id}: ${e.summary}`),
      },
      {
        id: 'INC-CLUSTER-02',
        title: 'Masqueraded Implant Execution, Persistence & LSASS Read',
        confidence: 96,
        severity: 'CRITICAL' as const,
        sharedKey: 'PID 4812 · svch0st_upd.exe · WinTelemetrySync',
        evidenceCount: hostEvents.length,
        sources: ['Sysmon EID-1', 'Sysmon EID-10', 'Sysmon EID-13', 'RAM malfind'],
        verdict: 'Unsigned .NET RAT running from AppData with HKCU Run-key persistence and credential dump attempt.',
        items: hostEvents.slice(0, 6).map((e) => `${e.id}: ${e.summary}`),
      },
      {
        id: 'INC-CLUSTER-03',
        title: 'Delayed Cloud OAuth Token Replay & Data Staging',
        confidence: 84,
        severity: 'HIGH' as const,
        sharedKey: 'm.patel · 198.51.100.42 · +14m API Lag',
        evidenceCount: cloudEvents.length,
        sources: ['M365 Graph Audit', 'SharePoint', 'GitHub Org Audit'],
        verdict: 'Replayed token accessed 42 finance files & attempted private repo read before delayed ingestion surfaced.',
        items: cloudEvents.map((e) => `${e.id}: ${e.summary}`),
      },
    ];
  }, []);

  const nginxTrap = `# Legal Defensive Honeytoken Trap (Nginx) — alerts SIEM when scanners probe decoy path
# Zero hack-back: ONLY logs request metadata and returns HTTP 404.
location = ${decoyPath} {
    access_log /var/log/nginx/canary_alerts.json json_analytics;
    add_header X-Canary-Trace "CNY-${nonce}" always;
    return 404;
}`;

  const envCanary = `# SYNTHETIC DECOY CANARY FILE — NOT A REAL CREDENTIAL
# Place in an authorized decoy folder or repo; alert on any file read (auditd / FIM).
CANARY_ID=CNY-${nonce}
APP_ENV=staging-decoy
DB_HOST=decoy-never-used.internal.example
ALERT_WEBHOOK=${webhook}
# Synthetic marker (intentionally invalid format so it grants ZERO real access)
DEPLOY_MARKER=NOTREAL_CANARY_TRAP_${nonce}`;

  const auditdRule = `# Linux auditd tripwire — alerts SOC immediately if any unauthorized user reads decoy file
-w /opt/decoy/.env.canary -p r -k canary_read_CNY_${nonce}
# Query hits: ausearch -k canary_read_CNY_${nonce} -i`;

  const selectedBlast = BLAST_SCENARIOS.find((b) => b.id === blastId) ?? BLAST_SCENARIOS[0];
  const cutsOn = selectedBlast.containmentCut.filter((_, i) => appliedCuts[`${selectedBlast.id}-${i}`]).length;
  const remainingExposure = Math.max(0, Math.round(((selectedBlast.containmentCut.length - cutsOn) / selectedBlast.containmentCut.length) * 100));

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Eye size={21} className="text-crimson" />
            Active Deception, Auto-Correlator &amp; Blast-Radius Lab
          </h1>
          <p className="view-subtitle">
            Turn the tables legally: fuse raw multi-source alerts into attack stories, deploy harmless canary tripwires that expose intruders, and simulate single-credential blast radius.
          </p>
        </div>
      </div>

      <div className="tab-strip">
        <button className={`tab-btn ${tab === 'correlate' ? 'active-red' : ''}`} onClick={() => setTab('correlate')}>
          <GitMerge size={13} /> Auto-Correlated Stories (3)
        </button>
        <button className={`tab-btn ${tab === 'canary' ? 'active-amber' : ''}`} onClick={() => setTab('canary')}>
          <BellRing size={13} /> Canary / Tripwire Generator
        </button>
        <button className={`tab-btn ${tab === 'blast' ? 'active-coral' : ''}`} onClick={() => setTab('blast')}>
          <ShieldAlert size={13} /> Blast-Radius Simulator
        </button>
      </div>

      {tab === 'correlate' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="alert-banner info">
            <GitMerge size={16} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>
              <strong>Noise Compression Engine:</strong> Correlated <strong>{SIEM_LOGS.length + PCAP_PACKETS.length}</strong> raw SIEM + PCAP signals down into{' '}
              <strong>{clusters.length} high-confidence Incident Stories</strong> using shared PID, IP, domain, and time pivots. Run the same engine on your own logs via{' '}
              <code className="mono">python3 backend/correlate_iocs.py</code>.
            </span>
          </div>

          {clusters.map((c) => (
            <div key={c.id} className="card col" style={{ gap: 8, borderColor: c.severity === 'CRITICAL' ? 'var(--crimson-border)' : 'var(--coral-border)' }}>
              <div className="flex-between">
                <div className="flex-row">
                  <span className="mono text-cyan" style={{ fontWeight: 700 }}>{c.id}</span>
                  <strong style={{ fontSize: 14.5 }}>{c.title}</strong>
                </div>
                <div className="flex-row">
                  <span className={`badge ${c.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}`}>
                    {c.severity} · {c.confidence}% CONF
                  </span>
                  <span className="badge badge-cyan">{c.evidenceCount} signals</span>
                </div>
              </div>
              <div className="mono text-amber" style={{ fontSize: 12 }}>Shared Pivot Key: {c.sharedKey}</div>
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{c.verdict}</div>
              <div className="flex-row" style={{ gap: 5 }}>
                {c.sources.map((s) => <span key={s} className="badge" style={{ fontSize: 12 }}>{s}</span>)}
              </div>
              <pre className="code-block" style={{ fontSize: 12 }}>{c.items.join('\n')}</pre>
            </div>
          ))}
        </div>
      )}

      {tab === 'canary' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card grid-2">
            <div className="col" style={{ gap: 4 }}>
              <label className="mono text-muted" style={{ fontSize: 12 }}>DECOY HTTP PATH (Nginx Trap)</label>
              <input className="input mono" value={decoyPath} onChange={(e) => setDecoyPath(e.target.value)} />
            </div>
            <div className="col" style={{ gap: 4 }}>
              <label className="mono text-muted" style={{ fontSize: 12 }}>SOC ALERT WEBHOOK LABEL</label>
              <div className="flex-row" style={{ flexWrap: 'nowrap' }}>
                <input className="input mono" value={webhook} onChange={(e) => setWebhook(e.target.value)} />
                <button className="btn btn-amber btn-sm" onClick={() => setNonce(makeId())}>
                  <RefreshCw size={12} /> Rotate ID
                </button>
              </div>
            </div>
          </div>

          <div className="alert-banner success">
            <BellRing size={15} style={{ flexShrink: 0 }} />
            <span>
              <strong>Active Defense, Zero Hack-Back:</strong> Every canary ID (<span className="mono">CNY-{nonce}</span>) is synthetic and harmless — it simply alerts your SOC the instant an intruder probes a decoy path or reads a bait file.
            </span>
          </div>

          <div className="card col">
            <div className="flex-between">
              <span className="card-title" style={{ margin: 0 }}>1. Nginx Decoy Endpoint Trap</span>
              <button className="btn btn-sm btn-cyan" onClick={() => copy('nginx', nginxTrap)}>
                {copiedKey === 'nginx' ? <Check size={12} /> : <Copy size={12} />} Copy
              </button>
            </div>
            <pre className="code-block" style={{ color: 'var(--cyan)' }}>{nginxTrap}</pre>
          </div>

          <div className="grid-2">
            <div className="card col">
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>2. Synthetic Decoy `.env` Canary</span>
                <button className="btn btn-sm btn-emerald" onClick={() => copy('env', envCanary)}>
                  {copiedKey === 'env' ? <Check size={12} /> : <Copy size={12} />} Copy
                </button>
              </div>
              <pre className="code-block" style={{ color: 'var(--emerald)' }}>{envCanary}</pre>
            </div>
            <div className="card col">
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>3. Linux `auditd` Read Tripwire</span>
                <button className="btn btn-sm btn-amber" onClick={() => copy('auditd', auditdRule)}>
                  {copiedKey === 'auditd' ? <Check size={12} /> : <Copy size={12} />} Copy
                </button>
              </div>
              <pre className="code-block" style={{ color: 'var(--amber)' }}>{auditdRule}</pre>
            </div>
          </div>
        </div>
      )}

      {tab === 'blast' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="toolbar">
            {BLAST_SCENARIOS.map((s) => (
              <button
                key={s.id}
                className={`btn btn-sm ${blastId === s.id ? 'btn-coral' : ''}`}
                onClick={() => setBlastId(s.id)}
              >
                {s.label}
              </button>
            ))}
          </div>

          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Remaining Exposure</div>
              <div className="kpi-value" style={{ color: remainingExposure === 0 ? 'var(--emerald)' : remainingExposure <= 40 ? 'var(--amber)' : 'var(--crimson)' }}>
                {remainingExposure}%
              </div>
              <div className="kpi-meta">{cutsOn} / {selectedBlast.containmentCut.length} cuts enabled</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Time to Impact</div>
              <div className="kpi-value text-amber" style={{ fontSize: 20 }}>{selectedBlast.timeToImpact}</div>
              <div className="kpi-meta">Uncontained worst-case</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Entry Vector</div>
              <div style={{ fontSize: 13, fontWeight: 700 }}>{selectedBlast.entryRisk}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Reachable Targets</div>
              <div className="kpi-value text-crimson">{selectedBlast.reachable.length}</div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card col">
              <div className="card-title">Reachable Blast Radius</div>
              {selectedBlast.reachable.map((r) => (
                <div key={r} style={{ padding: 8, borderRadius: 6, border: '1px solid var(--border-subtle)', background: 'var(--v2-inset)', fontSize: 12.5 }}>
                  {r}
                </div>
              ))}
              <div className="card-title" style={{ marginTop: 6 }}>Missing Guardrails</div>
              <div className="flex-row">
                {selectedBlast.missingGuards.map((g) => <span key={g} className="badge badge-medium">{g}</span>)}
              </div>
            </div>

            <div className="card col">
              <div className="card-title">Toggle Minimum Containment Cuts</div>
              {selectedBlast.containmentCut.map((cut, i) => {
                const key = `${selectedBlast.id}-${i}`;
                const active = Boolean(appliedCuts[key]);
                return (
                  <button
                    key={cut}
                    className={`btn ${active ? 'btn-emerald' : ''}`}
                    style={{ justifyContent: 'flex-start' }}
                    onClick={() => setAppliedCuts((p) => ({ ...p, [key]: !p[key] }))}
                  >
                    {active ? '✓ ENABLED: ' : '○ Enable: '} {cut}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
