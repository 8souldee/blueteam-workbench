import { useMemo, useRef, useState } from 'react';
import { Terminal, Radar, Globe, ShieldAlert, Send, Copy, Check } from 'lucide-react';
import { BURP_REQUESTS, NMAP_PRESETS, OSINT_DORKS } from '../data/securityDeck';

type DeckTab = 'kali' | 'nmap' | 'burp' | 'osint';

const INITIAL_TERM: Array<{ kind: 'sys' | 'cmd' | 'out'; text: string }> = [
  { kind: 'sys', text: 'BlueTeam Workbench — Kali SecOps Sandbox Shell (v2026.4)' },
  { kind: 'sys', text: 'Scope: Authorized Lab Simulation ONLY (10.14.22.0/24, RFC TEST-NET, .example)' },
  { kind: 'sys', text: 'Type "help" for available commands: nmap, tshark, strings, grep, volatility, burp, yara, parse_logs.py, whois, dig, status' },
];

function runSimCommand(raw: string): string {
  const cmd = raw.trim();
  const lower = cmd.toLowerCase();
  if (!cmd) return '';
  if (lower === 'help') {
    return [
      'Available simulated lab commands:',
      '  nmap 10.14.22.105        Run port & service scan on FIN-WKS-042',
      '  nmap 198.51.100.42       Inspect simulated C2 relay ports',
      '  tshark -r incident.pcap  Print RAT C2 packet summary',
      '  volatility malfind       Show injected RWX memory & PID 4812',
      '  yara scan svch0st_upd    Match Quasar/DarkLedger YARA rules',
      '  parse_logs.py            Normalize messy custom app logs to JSON',
      '  dig sync-edge.cobalt-relay.example',
      '  whois 198.51.100.42      Passive RFC TEST-NET lookup',
      '  strings svch0st_upd.exe  Extract key suspicious strings',
      '  status                   Show incident containment status',
      '  clear                    Clear terminal screen',
    ].join('\n');
  }
  if (lower.startsWith('nmap') && lower.includes('198.51.100.42')) {
    return `Starting Nmap 7.95 ( https://nmap.org ) — LAB SIMULATION
Nmap scan report for 198.51.100.42
Host is up (0.038s latency).
PORT     STATE    SERVICE        VERSION
22/tcp   filtered ssh            drop-policy
4443/tcp open     ssl/https-alt  DarkLedger-RAT C2 (self-signed CN=sync-edge.cobalt-relay.example)
6667/tcp closed   irc            blocked by FW-EDGE-01`;
  }
  if (lower.startsWith('nmap')) {
    return `Starting Nmap 7.95 ( https://nmap.org ) — LAB SIMULATION
Nmap scan report for FIN-WKS-042 (10.14.22.105)
Host is up (0.0021s latency).
PORT     STATE    SERVICE      VERSION
135/tcp  open     msrpc        Microsoft Windows RPC
445/tcp  open     microsoft-ds SMBv3.1.1 (HIGH: lateral exposure)
3389/tcp filtered ms-wbt-serv  RDP
4443/tcp open     ssl/unknown  [!] Reverse beacon -> 198.51.100.42 (PID 4812 svch0st_upd.exe)
5985/tcp open     wsman        WinRM HTTP`;
  }
  if (lower.startsWith('tshark')) {
    return `  1 0.000000 10.14.22.105 -> 10.14.22.2    DNS  sync-edge.cobalt-relay.example (A)
  3 0.041902 10.14.22.105 -> 203.0.113.77  HTTP GET /stage.ps1 [PowerShell/5.1]
  7 0.292884 10.14.22.105 -> 198.51.100.42 RAT  {"op":"HELLO","pid":4812,"key":"0x5A"}
  8 0.331044 198.51.100.42 -> 10.14.22.105 RAT  TASK: reg_persist (WinTelemetrySync)
  9 4.112090 10.14.22.105 -> 10.14.22.14   SMB  Negotiate \\\\10.14.22.14\\IPC$`;
  }
  if (lower.includes('volatility')) {
    return `Volatility 3 Framework 2.7.0 — malfind + netscan
PID   Process          VAD Start     Protection               Tag
4812  svch0st_upd.exe  0x01a40000    PAGE_EXECUTE_READWRITE   MZ_IN_RAM (Entropy 7.42)
6128  explorer.exe     0x7ff9001200  PAGE_EXECUTE_READWRITE   Injected by PID 4812
ACTIVE SOCKET: 10.14.22.105:51842 -> 198.51.100.42:4443 ESTABLISHED (PID 4812)`;
  }
  if (lower.startsWith('yara')) {
    return `MATCH DarkLedger_QuasarRAT_2026  svch0st_upd.exe
  $mutex = "Global\\\\QL_RAT_2026_MUTEX"
  $runkey = "WinTelemetrySync"
  $xor_hint = 0x5A  (30-byte C2 array -> sync-edge.cobalt-relay.example)`;
  }
  if (lower.includes('parse_logs')) {
    return `{
  "schema_version": "ecs-lite/1.0",
  "severity": "CRITICAL",
  "component": "net_bridge",
  "host": "FIN-WKS-042",
  "pid": 4812,
  "dst_ip": "198.51.100.42",
  "dst_port": 4443,
  "encoded_payload": "aHR0cHM6Ly9zeW5jLWVkZ2UuY29iYWx0LXJlbGF5LmV4YW1wbGU6NDQ0My9hcGkvdjIvYmVhY29u"
}`;
  }
  if (lower.startsWith('dig')) {
    return `;; ANSWER SECTION (SIMULATED):
sync-edge.cobalt-relay.example.  30  IN  A  198.51.100.42
;; Note: TTL=30s flags fast-flux / rotating C2 infrastructure.`;
  }
  if (lower.startsWith('whois')) {
    return `NetRange: 198.51.100.0 - 198.51.100.255 (TEST-NET-2, RFC 5737 Documentation)
SimLabel: Simulated Bulletproof Relay (ASN-64512) | Domain Age: 4 days`;
  }
  if (lower.startsWith('strings')) {
    return `Global\\QL_RAT_2026_MUTEX
HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync
c3luYy1lZGdlLmNvYmFsdC1yZWxheS5leGFtcGxl
/api/v2/beacon
update_helper.dll`;
  }
  if (lower === 'status') {
    return `[INC-2026-0419] Host: FIN-WKS-042 | Implant: svch0st_upd.exe (4812) | C2: sync-edge.cobalt-relay.example:4443 | Status: AWAITING ANALYST SUBMISSION`;
  }
  return `bash: simulated shell — "${cmd.split(' ')[0]}" not in lab command set. Type "help" for available commands.`;
}

export function CommandDeckView() {
  const [tab, setTab] = useState<DeckTab>('kali');

  // Nmap
  const [nmapId, setNmapId] = useState(NMAP_PRESETS[0].id);
  const activeNmap = NMAP_PRESETS.find((p) => p.id === nmapId) ?? NMAP_PRESETS[0];

  // Burp
  const [burpId, setBurpId] = useState(BURP_REQUESTS[0].id);
  const [burpSentCount, setBurpSentCount] = useState(0);
  const activeBurp = BURP_REQUESTS.find((r) => r.id === burpId) ?? BURP_REQUESTS[0];

  // Kali Terminal
  const [history, setHistory] = useState(INITIAL_TERM);
  const [termInput, setTermInput] = useState('');
  const endRef = useRef<HTMLDivElement>(null);

  // OSINT
  const [osintDomain, setOsintDomain] = useState('cobalt-relay.example');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const execTerm = (cmd: string) => {
    const trimmed = cmd.trim();
    if (!trimmed) return;
    if (trimmed.toLowerCase() === 'clear') {
      setHistory(INITIAL_TERM);
      setTermInput('');
      return;
    }
    const out = runSimCommand(trimmed);
    setHistory((prev) => [...prev, { kind: 'cmd', text: trimmed }, { kind: 'out', text: out }]);
    setTermInput('');
    setTimeout(() => endRef.current?.scrollIntoView({ behavior: 'smooth' }), 30);
  };

  const copyDork = (id: string, val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const safeDomain = useMemo(
    () => osintDomain.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '') || 'example.com',
    [osintDomain]
  );

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Terminal size={21} className="text-coral" />
            SecOps Command Deck — Kali, Nmap, Burp &amp; OSINT
          </h1>
          <p className="view-subtitle">
            Authorized lab simulations of classic offensive/defensive interfaces unified with your SOC investigation.
          </p>
        </div>
      </div>

      <div className="tab-strip" role="tablist">
        <button className={`tab-btn ${tab === 'kali' ? 'active-emerald' : ''}`} onClick={() => setTab('kali')}>
          <Terminal size={14} /> Kali Terminal (Sim)
        </button>
        <button className={`tab-btn ${tab === 'nmap' ? 'active' : ''}`} onClick={() => setTab('nmap')}>
          <Radar size={14} /> Nmap Scanner
        </button>
        <button className={`tab-btn ${tab === 'burp' ? 'active-coral' : ''}`} onClick={() => setTab('burp')}>
          <ShieldAlert size={14} /> Burp Proxy / Repeater
        </button>
        <button className={`tab-btn ${tab === 'osint' ? 'active-amber' : ''}`} onClick={() => setTab('osint')}>
          <Globe size={14} /> OSINT &amp; Search Dorks
        </button>
      </div>

      {/* ── KALI TERMINAL ── */}
      {tab === 'kali' && (
        <div className="col" style={{ gap: 10 }}>
          <div className="toolbar">
            {['nmap 10.14.22.105', 'tshark -r incident.pcap', 'volatility malfind', 'yara scan svch0st_upd', 'parse_logs.py', 'strings svch0st_upd.exe'].map((q) => (
              <button key={q} className="btn btn-sm" onClick={() => execTerm(q)}>
                $ {q}
              </button>
            ))}
          </div>
          <div className="terminal-shell">
            <div className="terminal-bar">
              <div className="terminal-dots">
                <span style={{ background: '#ff2e5b' }} />
                <span style={{ background: '#ffb020' }} />
                <span style={{ background: '#00e676' }} />
              </div>
              <span>analyst@kali-blueteam: ~/inc-2026-0419</span>
              <span className="badge badge-ok" style={{ fontSize: 10 }}>SANDBOXED</span>
            </div>
            <div className="terminal-output">
              {history.map((line, i) => (
                <div
                  key={i}
                  style={{
                    color:
                      line.kind === 'sys'
                        ? 'var(--cyan)'
                        : line.kind === 'cmd'
                          ? 'var(--emerald)'
                          : 'var(--text-secondary)',
                    marginBottom: line.kind === 'out' ? 8 : 2,
                  }}
                >
                  {line.kind === 'cmd' ? `┌──(analyst㉿kali)-[~/inc-0419]\n└─$ ${line.text}` : line.text}
                </div>
              ))}
              <div ref={endRef} />
            </div>
            <form
              className="terminal-input-row"
              onSubmit={(e) => {
                e.preventDefault();
                execTerm(termInput);
              }}
            >
              <span className="terminal-prompt">analyst@kali:~$</span>
              <input
                id="kali-terminal-input"
                className="terminal-input"
                value={termInput}
                onChange={(e) => setTermInput(e.target.value)}
                placeholder='Type command (e.g. help, nmap 10.14.22.105, volatility malfind)...'
                autoComplete="off"
              />
            </form>
          </div>
        </div>
      )}

      {/* ── NMAP SCANNER ── */}
      {tab === 'nmap' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="toolbar">
            {NMAP_PRESETS.map((p) => (
              <button
                key={p.id}
                className={`btn btn-sm ${nmapId === p.id ? 'btn-cyan' : ''}`}
                onClick={() => setNmapId(p.id)}
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="card">
            <div className="flex-between" style={{ marginBottom: 10 }}>
              <code className="text-emerald" style={{ fontSize: 12 }}>$ {activeNmap.command}</code>
              <span className="badge badge-cyan">OS: {activeNmap.os} · {activeNmap.latency}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr><th>Port / Proto</th><th>State</th><th>Service</th><th>Version / Banner</th><th>CVSS</th><th>Risk</th><th>Security Assessment</th></tr>
                </thead>
                <tbody>
                  {activeNmap.ports.map((p) => (
                    <tr key={p.port} className={p.risk === 'CRITICAL' ? 'row-alert' : p.risk === 'HIGH' ? 'row-warn' : ''}>
                      <td className="mono" style={{ color: 'var(--text-primary)', fontWeight: 700 }}>{p.port}/{p.proto}</td>
                      <td><span className={`badge ${p.state === 'open' ? 'badge-cyan' : 'badge'}`}>{p.state}</span></td>
                      <td className="mono">{p.service}</td>
                      <td className="mono" style={{ color: 'var(--text-primary)' }}>{p.version}</td>
                      <td className="mono">{p.cvss > 0 ? p.cvss.toFixed(1) : '—'}</td>
                      <td>
                        <span className={`badge ${p.risk === 'CRITICAL' ? 'badge-critical' : p.risk === 'HIGH' ? 'badge-high' : p.risk === 'MEDIUM' ? 'badge-medium' : 'badge-low'}`}>
                          {p.risk}
                        </span>
                      </td>
                      <td>{p.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ── BURP PROXY / REPEATER ── */}
      {tab === 'burp' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="flex-between">
            <div className="toolbar">
              {BURP_REQUESTS.map((r) => (
                <button
                  key={r.id}
                  className={`btn btn-sm ${burpId === r.id ? 'btn-coral' : ''}`}
                  onClick={() => setBurpId(r.id)}
                >
                  {r.label}
                </button>
              ))}
            </div>
            <button className="btn btn-coral btn-sm" onClick={() => setBurpSentCount((c) => c + 1)}>
              <Send size={13} /> Replay in Lab Repeater {burpSentCount > 0 ? `(${burpSentCount})` : ''}
            </button>
          </div>

          <div className="grid-2">
            <div className="card col" style={{ gap: 6 }}>
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>Intercepted Request</span>
                <span className="badge badge-coral">{activeBurp.method}</span>
              </div>
              <pre className="code-block" style={{ color: '#ffd6c2', minHeight: 190 }}>{activeBurp.rawRequest}</pre>
            </div>
            <div className="card col" style={{ gap: 6 }}>
              <div className="flex-between">
                <span className="card-title" style={{ margin: 0 }}>Server Response</span>
                <span className="badge badge-ok">HTTP {activeBurp.status}</span>
              </div>
              <pre className="code-block" style={{ color: '#bfefff', minHeight: 190 }}>{activeBurp.rawResponse}</pre>
            </div>
          </div>

          <div className="card col" style={{ gap: 8 }}>
            <div className="card-title" style={{ margin: 0 }}>Automated Header &amp; Security Findings</div>
            {activeBurp.findings.map((f) => (
              <div key={f.name} style={{ padding: 10, borderRadius: 8, border: '1px solid var(--border-subtle)', background: '#05080c' }}>
                <div className="flex-between">
                  <strong style={{ fontSize: 13 }}>{f.name}</strong>
                  <span className={`badge ${f.sev === 'CRITICAL' ? 'badge-critical' : f.sev === 'HIGH' ? 'badge-high' : 'badge-medium'}`}>{f.sev}</span>
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>{f.detail}</div>
                <div style={{ fontSize: 11.5, color: 'var(--emerald)', marginTop: 3 }}>Fix: {f.fix}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── OSINT & SEARCH DORKS ── */}
      {tab === 'osint' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card" style={{ padding: 12 }}>
            <div className="toolbar">
              <label className="mono text-muted" style={{ fontSize: 11.5 }}>Authorized Domain:</label>
              <input
                className="input mono"
                style={{ maxWidth: 280 }}
                value={osintDomain}
                onChange={(e) => setOsintDomain(e.target.value)}
                placeholder="yourdomain.example"
              />
              <span className="text-muted" style={{ fontSize: 11.5 }}>
                Generates ready-to-run Google, Shodan, Censys, crt.sh &amp; GitHub dorks (zero API keys / no CAPTCHA bypass).
              </span>
            </div>
          </div>
          <div className="grid-2">
            {OSINT_DORKS.map((d) => {
              const built = d.template(safeDomain);
              return (
                <div key={d.id} className="card col" style={{ gap: 8 }}>
                  <div className="flex-between">
                    <span className="badge badge-amber">{d.engine}</span>
                    <button className="btn btn-sm" onClick={() => copyDork(d.id, built)}>
                      {copiedId === d.id ? <Check size={12} /> : <Copy size={12} />}
                      {copiedId === d.id ? 'Copied' : 'Copy Query'}
                    </button>
                  </div>
                  <div style={{ fontSize: 13.5, fontWeight: 700 }}>{d.title}</div>
                  <pre className="code-block" style={{ fontSize: 11, color: 'var(--cyan)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                    {built}
                  </pre>
                  <div style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>{d.why}</div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
