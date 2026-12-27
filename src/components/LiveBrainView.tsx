import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Brain,
  Play,
  Pause,
  RotateCcw,
  EyeOff,
  Eye,
  Upload,
  Sparkles,
  ShieldAlert,
} from 'lucide-react';
import { SIEM_LOGS } from '../data/incidentData';
import { extractIocs } from '../utils/cryptoLab';

interface ControlDef {
  id: string;
  label: string;
  cat: string;
  catches: RegExp;
  defaultOn: boolean;
  blindNote: string;
}

const CONTROLS: ControlDef[] = [
  {
    id: 'ps4104',
    label: 'PowerShell Script Block (4104)',
    cat: 'Endpoint',
    catches: /powershell|-enc|encodedcommand/i,
    defaultOn: false,
    blindNote: 'Hidden Base64 download cradles vanish from triage.',
  },
  {
    id: 'sysmon13',
    label: 'Sysmon Persistence (EID 1/10/13/23)',
    cat: 'Endpoint',
    catches: /sysmon|winEvent|4812|svch0st|WinTelemetrySync|lsass/i,
    defaultOn: true,
    blindNote: 'Process creation, LSASS reads & Run-key persistence go dark.',
  },
  {
    id: 'egress4443',
    label: 'Egress Proxy & TLS JA3 (TCP/4443)',
    cat: 'Network',
    catches: /4443|198\.51\.100\.42|cobalt-relay|netflow|suricata|beacon/i,
    defaultOn: false,
    blindNote: 'Outbound C2 beacons slip silently past legacy 6667 blocks.',
  },
  {
    id: 'etl_parse',
    label: 'Python Custom Log ETL Parser',
    cat: 'SIEM',
    catches: /telemetry_shim|net_bridge|cfg_loader|ledger_agent|c3luYy1lZGdl/i,
    defaultOn: false,
    blindNote: 'Messy raw app logs stay unindexed & invisible to SIEM alerts.',
  },
  {
    id: 'cloud_stream',
    label: 'Real-Time Cloud Audit Webhooks',
    cat: 'Cloud',
    catches: /cloud|m365|sharepoint|oauth|github-org|lag=/i,
    defaultOn: false,
    blindNote: '14-minute API polling lag hides OAuth token replay & exfil.',
  },
  {
    id: 'smb_sign',
    label: 'Internal SMB/445 & RAM Forensics',
    cat: 'Lateral',
    catches: /445|smb|zeek|volatility|malfind|netscan|explorer\.exe/i,
    defaultOn: true,
    blindNote: 'Lateral DC-01 probes & injected RWX memory remain unseen.',
  },
];

const REPLAY_STAGES = [
  { id: 'lnk', label: 'LNK Phish', x: 75, y: 120, triggerIdx: 1 },
  { id: 'ps', label: 'PS -Enc', x: 225, y: 120, triggerIdx: 3 },
  { id: 'rat', label: 'PID 4812', x: 390, y: 70, triggerIdx: 7 },
  { id: 'reg', label: 'Run Key', x: 390, y: 175, triggerIdx: 11 },
  { id: 'c2', label: 'C2 :4443', x: 585, y: 65, triggerIdx: 15 },
  { id: 'cloud', label: 'M365 OAuth', x: 585, y: 135, triggerIdx: 21 },
  { id: 'dc', label: 'DC-01 SMB', x: 585, y: 205, triggerIdx: 24 },
];

const REPLAY_EDGES = [
  ['lnk', 'ps'],
  ['ps', 'rat'],
  ['rat', 'reg'],
  ['rat', 'c2'],
  ['rat', 'cloud'],
  ['rat', 'dc'],
];

interface LiveBrainViewProps {
  onSendToAi: (prompt: string) => void;
}

export function LiveBrainView({ onSendToAi }: LiveBrainViewProps) {
  const orderedLogs = useMemo(
    () => [...SIEM_LOGS].sort((a, b) => a.ts.localeCompare(b.ts)),
    []
  );

  // Time-travel scrubber
  const [cursor, setCursor] = useState(orderedLogs.length - 1);
  const [playing, setPlaying] = useState(false);

  // Blind-spot flight simulator toggles
  const [enabled, setEnabled] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(CONTROLS.map((c) => [c.id, c.defaultOn]))
  );

  // Custom live artifact brain
  const fileRef = useRef<HTMLInputElement>(null);
  const [customName, setCustomName] = useState<string>('');
  const [customText, setCustomText] = useState<string>('');

  useEffect(() => {
    if (!playing) return;
    const t = window.setInterval(() => {
      setCursor((c) => {
        if (c >= orderedLogs.length - 1) {
          setPlaying(false);
          return c;
        }
        return c + 1;
      });
    }, 650);
    return () => window.clearInterval(t);
  }, [playing, orderedLogs.length]);

  const currentLog = orderedLogs[cursor];
  const visibleWindow = orderedLogs.slice(0, cursor + 1);

  const isEventCaught = (text: string) =>
    CONTROLS.some((c) => enabled[c.id] && c.catches.test(text));

  const threatWindow = useMemo(
    () => visibleWindow.filter((l) => l.severity === 'CRITICAL' || l.severity === 'HIGH'),
    [visibleWindow]
  );
  const caughtCount = useMemo(
    () => threatWindow.filter((l) => isEventCaught(`${l.source} ${l.feed} ${l.summary} ${l.raw}`)).length,
    [threatWindow, enabled]
  );
  const detectionPct = threatWindow.length ? Math.round((caughtCount / threatWindow.length) * 100) : 100;
  const blindCount = threatWindow.length - caughtCount;

  const customIocs = useMemo(() => (customText ? extractIocs(customText) : null), [customText]);
  const customLines = useMemo(
    () => (customText ? customText.split(/\r?\n/).filter((l) => l.trim()).length : 0),
    [customText]
  );

  const handleUpload = async (file: File | undefined) => {
    if (!file) return;
    const txt = await file.text();
    setCustomName(file.name);
    setCustomText(txt.slice(0, 120000));
  };

  const toggleAll = (val: boolean) => {
    setEnabled(Object.fromEntries(CONTROLS.map((c) => [c.id, val])));
  };

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Brain size={21} className="text-cyan" />
            Live Session Brain — Time-Travel &amp; Blind-Spot Simulator
          </h1>
          <p className="view-subtitle">
            Rewind and replay the full intrusion frame by frame, toggle defensive controls to watch blind spots appear live, or ingest your own real log/config artifact.
          </p>
        </div>
        <button
          className="btn btn-cyan btn-sm"
          onClick={() => {
            const summary = `Detection Coverage: ${detectionPct}% (${caughtCount}/${threatWindow.length} high/crit events caught, ${blindCount} blind spots). Disabled controls: ${CONTROLS.filter((c) => !enabled[c.id]).map((c) => c.label).join(', ') || 'none'}.`;
            onSendToAi(`Analyze this Blind-Spot Simulator state and give the exact top 3 hardening moves:\n${summary}`);
          }}
        >
          <Sparkles size={13} /> Brief Sentinel AI
        </button>
      </div>

      {/* KPI Strip */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Replay Frame</div>
          <div className="kpi-value text-cyan">{cursor + 1} / {orderedLogs.length}</div>
          <div className="kpi-meta mono">{currentLog.ts.replace('2026-12-26T', '')} UTC</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Live Detection Rate</div>
          <div className="kpi-value" style={{ color: detectionPct >= 80 ? 'var(--emerald)' : detectionPct >= 50 ? 'var(--amber)' : 'var(--crimson)' }}>
            {detectionPct}%
          </div>
          <div className="kpi-meta">{caughtCount} caught · {blindCount} missed</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Controls</div>
          <div className="kpi-value text-emerald">
            {CONTROLS.filter((c) => enabled[c.id]).length} / {CONTROLS.length}
          </div>
          <div className="kpi-meta">Toggle switches below to test gaps</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Feed / Severity</div>
          <div style={{ fontSize: 14, fontWeight: 700, color: currentLog.severity === 'CRITICAL' ? '#ff6b8b' : 'var(--text-primary)' }}>
            {currentLog.feed.toUpperCase()} · {currentLog.severity}
          </div>
          <div className="kpi-meta truncate">{currentLog.host}</div>
        </div>
      </div>

      {/* Time-Travel Scrubber + Animated Kill-Chain SVG */}
      <div className="card col" style={{ gap: 12 }}>
        <div className="flex-between">
          <div className="flex-row">
            <button
              id="btn-replay-play"
              className={`btn btn-sm ${playing ? 'btn-amber' : 'btn-cyan'}`}
              onClick={() => {
                if (cursor >= orderedLogs.length - 1) setCursor(0);
                setPlaying((p) => !p);
              }}
            >
              {playing ? <Pause size={13} /> : <Play size={13} />}
              {playing ? 'Pause Replay' : 'Play Breach Replay'}
            </button>
            <button className="btn btn-sm" onClick={() => { setPlaying(false); setCursor(0); }}>
              <RotateCcw size={13} /> Start (08:10Z)
            </button>
            <button className="btn btn-sm btn-emerald" onClick={() => toggleAll(true)}>All Controls ON</button>
            <button className="btn btn-sm btn-crimson" onClick={() => toggleAll(false)}>All OFF (Dark)</button>
          </div>
          <span className="mono text-cyan" style={{ fontSize: 12 }}>{currentLog.id}: {currentLog.ts.replace('2026-12-26T', '')}</span>
        </div>

        <input
          type="range"
          min={0}
          max={orderedLogs.length - 1}
          value={cursor}
          onChange={(e) => { setPlaying(false); setCursor(Number(e.target.value)); }}
          aria-label="Incident time-travel scrubber"
          style={{ width: '100%', accentColor: '#00e5ff' }}
        />

        <div className="split-asym">
          <div style={{ overflowX: 'auto' }}>
            <svg viewBox="0 0 680 250" style={{ width: '100%', minWidth: 520, background: '#030508', borderRadius: 10, border: '1px solid var(--border-subtle)' }}>
              {REPLAY_EDGES.map(([a, b]) => {
                const n1 = REPLAY_STAGES.find((s) => s.id === a)!;
                const n2 = REPLAY_STAGES.find((s) => s.id === b)!;
                const lit = cursor >= n2.triggerIdx;
                return (
                  <line
                    key={`${a}-${b}`}
                    x1={n1.x + 50}
                    y1={n1.y}
                    x2={n2.x - 50}
                    y2={n2.y}
                    stroke={lit ? '#ff2e5b' : '#1b2636'}
                    strokeWidth={lit ? 2.4 : 1.3}
                    strokeDasharray={lit ? undefined : '4 4'}
                  />
                );
              })}
              {REPLAY_STAGES.map((st) => {
                const reached = cursor >= st.triggerIdx;
                const caught =
                  (st.id === 'ps' && enabled.ps4104) ||
                  ((st.id === 'rat' || st.id === 'reg') && enabled.sysmon13) ||
                  (st.id === 'c2' && (enabled.egress4443 || enabled.etl_parse)) ||
                  (st.id === 'cloud' && enabled.cloud_stream) ||
                  (st.id === 'dc' && enabled.smb_sign);
                const stroke = !reached ? '#263447' : caught ? '#00e676' : '#ff2e5b';
                return (
                  <g key={st.id} transform={`translate(${st.x - 50}, ${st.y - 22})`}>
                    <rect width="100" height="44" rx="8" fill={reached ? '#0c121b' : '#05070a'} stroke={stroke} strokeWidth={reached ? 2.2 : 1.2} />
                    <text x="50" y="19" textAnchor="middle" fill={reached ? '#f2f7fc' : '#52657c'} fontSize="11" fontWeight="700">{st.label}</text>
                    <text x="50" y="34" textAnchor="middle" fill={stroke} fontSize="9.5" fontFamily="monospace">
                      {!reached ? 'PENDING' : caught ? 'CAUGHT' : 'BLIND SPOT'}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="col" style={{ gap: 6, maxHeight: 245, overflowY: 'auto' }}>
            {CONTROLS.map((ctrl) => {
              const on = Boolean(enabled[ctrl.id]);
              return (
                <button
                  key={ctrl.id}
                  onClick={() => setEnabled((p) => ({ ...p, [ctrl.id]: !p[ctrl.id] }))}
                  style={{
                    textAlign: 'left',
                    padding: '8px 10px',
                    borderRadius: 8,
                    border: `1px solid ${on ? 'var(--emerald-border)' : 'var(--crimson-border)'}`,
                    background: on ? 'rgba(0,230,118,0.06)' : 'rgba(255,46,91,0.05)',
                    display: 'flex',
                    alignItems: 'flex-start',
                    justifyContent: 'space-between',
                    gap: 8,
                  }}
                >
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 700, color: on ? 'var(--emerald)' : '#ff8da5' }}>
                      {ctrl.label}
                    </div>
                    <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>{on ? `${ctrl.cat} Telemetry Active` : ctrl.blindNote}</div>
                  </div>
                  {on ? <Eye size={14} className="text-emerald" /> : <EyeOff size={14} className="text-crimson" />}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Live Event Feed Filtered by Blind Spots */}
      <div className="card col" style={{ gap: 8 }}>
        <div className="flex-between">
          <span className="card-title" style={{ margin: 0 }}>
            <ShieldAlert size={15} className="text-amber" />
            Visible Telemetry at Frame {cursor + 1} (High / Critical Events)
          </span>
          <span className="mono text-muted" style={{ fontSize: 11 }}>Red = Missed by current controls</span>
        </div>
        <div className="table-wrap" style={{ maxHeight: 240 }}>
          <table className="data-table">
            <thead><tr><th>Time</th><th>ID</th><th>Visibility</th><th>Event Summary</th></tr></thead>
            <tbody>
              {[...threatWindow].reverse().slice(0, 12).map((ev) => {
                const seen = isEventCaught(`${ev.source} ${ev.feed} ${ev.summary} ${ev.raw}`);
                return (
                  <tr key={ev.id} className={seen ? '' : 'row-alert'} style={{ opacity: seen ? 1 : 0.72 }}>
                    <td className="mono" style={{ whiteSpace: 'nowrap', fontSize: 11 }}>{ev.ts.replace('2026-12-26T', '')}</td>
                    <td className="mono">{ev.id}</td>
                    <td><span className={`badge ${seen ? 'badge-ok' : 'badge-critical'}`}>{seen ? 'VISIBLE' : 'BLIND SPOT'}</span></td>
                    <td style={{ color: seen ? 'var(--text-primary)' : '#ff8da5' }}>{ev.summary}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Custom Artifact Ingestion */}
      <div className="card col" style={{ gap: 10 }}>
        <div className="flex-between">
          <div>
            <div className="card-title" style={{ margin: 0 }}>Ingest Your Own Real Artifact (Local RAM Only)</div>
            <div className="view-subtitle" style={{ margin: 0 }}>Drop a `.log`, `.eml`, `.json`, `.txt`, or `requirements.txt` to extract IOCs &amp; send straight to Sentinel AI.</div>
          </div>
          <button className="btn btn-cyan btn-sm" onClick={() => fileRef.current?.click()}>
            <Upload size={13} /> Load Real File
          </button>
          <input ref={fileRef} type="file" style={{ display: 'none' }} onChange={(e) => handleUpload(e.target.files?.[0])} />
        </div>
        {customIocs && (
          <div className="col" style={{ gap: 8 }}>
            <div className="flex-between">
              <span className="badge badge-ok">{customName} · {customLines} lines</span>
              <button
                className="btn btn-emerald btn-sm"
                onClick={() =>
                  onSendToAi(
                    `Analyze this real uploaded artifact (${customName}, ${customLines} lines) and extract defensive findings, risk level, and recommended Sigma/remediation:\n\n${customText.slice(0, 6000)}`
                  )
                }
              >
                <Sparkles size={12} /> Send to Sentinel AI
              </button>
            </div>
            <div className="flex-row">
              {customIocs.ips.map((x) => <span key={x} className="badge badge-high">IP: {x}</span>)}
              {customIocs.domains.map((x) => <span key={x} className="badge badge-critical">DOM: {x}</span>)}
              {customIocs.hashes.map((x) => <span key={x} className="badge badge-cyan">HASH: {x.slice(0, 12)}…</span>)}
              {customIocs.urls.map((x) => <span key={x} className="badge badge-medium">URL: {x.slice(0, 32)}…</span>)}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
