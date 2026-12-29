import { useMemo, useRef, useState } from 'react';
import { Terminal, Radar, Globe, ShieldAlert, Send, Copy, Check } from 'lucide-react';
import { BURP_REQUESTS, NMAP_PRESETS, OSINT_DORKS } from '../data/securityDeck';

type DeckTab = 'kali' | 'nmap' | 'burp' | 'osint';

const INITIAL_TERM: Array<{ kind: 'sys' | 'cmd' | 'out'; text: string }> = [
  { kind: 'sys', text: 'BlueTeam Workbench — Simulated Lab Terminal (Browser Sandbox)' },
  { kind: 'sys', text: 'NOTE: Offline HTML cannot run real OS commands (apt/sudo/sockets). For real tools on Android use Termux; on PC use Docker.' },
  { kind: 'sys', text: 'Type "help" for all lab commands (nmap, tshark, grep, burp, volatility, yara, ip a, ls, cat, ps, ss, whois, dig, strings, status).' },
];

const SIM_FILES: Record<string, string> = {
  'custom_app_logs.txt': `2026-12-26 08:10:02Z :: [ledger_agent] INFO host=FIN-WKS-042 pid=2210 -> gc_cycle ok
2026-12-26 08:15:39Z | [telemetry_shim] WARN host=FIN-WKS-042 pid=4812 -> mutex=Global\\QL_RAT_2026_MUTEX blob=c3luYy1lZGdlLmNvYmFsdC1yZWxheS5leGFtcGxl
2026-12-26 08:18:46Z :: [net_bridge] ALERT host=FIN-WKS-042 pid=4812 dst=198.51.100.42:4443 -> b64=aHR0cHM6Ly9zeW5jLWVkZ2UuY29iYWx0LXJlbGF5LmV4YW1wbGU6NDQ0My9hcGkvdjIvYmVhY29u`,
  'notes.txt': `Case: INC-2026-0419 (Simulated)
Host: FIN-WKS-042 (10.14.22.105)
Suspect PID: 4812 (svch0st_upd.exe)
Persistence: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync`,
  'ioc_summary.txt': `sync-edge.cobalt-relay.example
198.51.100.42:4443
203.0.113.77:8443
svch0st_upd.exe
WinTelemetrySync`,
};

function runSimCommand(raw: string): string {
  const cmd = raw.trim();
  const lower = cmd.toLowerCase();
  const bin = lower.split(/\s+/)[0];
  if (!cmd) return '';

  if (lower === 'help') {
    return [
      'Available SIMULATED lab commands (INC-2026-0419):',
      '  ls / pwd / whoami / id / uname / date   Lab environment info',
      '  cat <file>               Read lab files (custom_app_logs.txt, notes.txt, ioc_summary.txt)',
      '  grep <pattern> [file]    Search lab files & IOCs',
      '  ip a / ifconfig / ipconfig   Show simulated network interfaces',
      '  ps / ss / netstat        Show simulated processes & TCP/4443 socket',
      '  nmap 10.14.22.105        Simulated port & service scan (FIN-WKS-042)',
      '  nmap 198.51.100.42       Simulated C2 relay scan',
      '  tshark -r incident.pcap  Print RAT C2 packet summary',
      '  burp                     Show intercepted C2 HTTP/API findings summary',
      '  volatility malfind       Show injected RWX memory & PID 4812',
      '  yara scan svch0st_upd    Match Quasar-style RAT YARA rules',
      '  parse_logs.py            Normalize messy custom app logs to JSON',
      '  dig sync-edge.cobalt-relay.example',
      '  whois 198.51.100.42      Passive RFC TEST-NET lookup',
      '  strings svch0st_upd.exe  Extract key suspicious strings',
      '  status / clear           Incident status or clear screen',
    ].join('\n');
  }

  if (bin === 'sudo' || bin === 'apt' || bin === 'apt-get' || bin === 'pkg' || bin === 'pip' || bin === 'pip3') {
    return `[Browser Sandbox — Simulated] "${bin}" cannot install packages inside an offline HTML file.
To run REAL Linux security tools:
  • Android: Install Termux -> pkg install python nmap tcpdump openssl dnsutils whois sqlite jq git
  • Desktop: Run "docker compose --profile full up --build -d blueteam-full"`;
  }
  if (bin === 'curl' || bin === 'wget' || bin === 'ping') {
    return `[Browser Sandbox — Simulated] Raw outbound "${bin}" requests are blocked by the browser.
Use "Universal Drop-Box" for offline static analysis or run backend/vuln_intel.py & osint_passive.py on Termux/Linux.`;
  }
  if (lower === 'pwd') return '/home/analyst/inc-2026-0419';
  if (lower === 'whoami') return 'analyst (simulated lab user)';
  if (lower === 'id') return 'uid=1000(analyst) gid=1000(analyst) groups=1000(analyst),27(soc-lab)';
  if (lower.startsWith('uname')) return 'Linux kali-blueteam-sim 6.8.0-lab #1 SMP (SIMULATED SANDBOX)';
  if (lower === 'date') return new Date().toUTCString();
  if (lower.startsWith('echo ')) return cmd.slice(5);
  if (lower === 'ls' || lower.startsWith('ls ')) {
    return 'custom_app_logs.txt   incident.pcap   ioc_summary.txt   notes.txt   parse_logs.py   svch0st_upd.exe';
  }
  if (lower.startsWith('cat ')) {
    const file = cmd.slice(4).trim();
    if (SIM_FILES[file]) return `[SIMULATED ${file}]\n${SIM_FILES[file]}`;
    return `cat: ${file}: try one of: ${Object.keys(SIM_FILES).join(', ')}`;
  }
  if (lower.startsWith('grep')) {
    const parts = cmd.split(/\s+/).slice(1).filter((p) => !p.startsWith('-'));
    const pattern = (parts[0] ?? '').replace(/^["']|["']$/g, '');
    if (!pattern) return 'Usage: grep <pattern> [file]   (example: grep 4812 custom_app_logs.txt)';
    const hay = Object.entries(SIM_FILES)
      .filter(([name]) => !parts[1] || name === parts[1])
      .flatMap(([name, body]) =>
        body
          .split('\n')
          .filter((line) => line.toLowerCase().includes(pattern.toLowerCase()))
          .map((line) => `${name}: ${line}`)
      );
    return hay.length ? hay.join('\n') : `(no matches for "${pattern}" in simulated lab files)`;
  }
  if (lower === 'ipconfig' || lower === 'ifconfig' || lower.startsWith('ip ') || lower === 'ip') {
    return `[SIMULATED LAB INTERFACES — NOT YOUR DEVICE]
eth0: UP  inet 10.14.22.105/24  brd 10.14.22.255  (FIN-WKS-042)
      Default Gateway: 10.14.22.1  DNS: 10.14.22.2
lo:   UP  inet 127.0.0.1/8`;
  }
  if (lower === 'ps' || lower.startsWith('ps ')) {
    return `[SIMULATED PROCESS LIST — FIN-WKS-042]
PID   PPID  USER          COMMAND
1840  1     CORP\\m.patel  explorer.exe
3720  1840  CORP\\m.patel  cmd.exe /c start /min
3904  3720  CORP\\m.patel  powershell.exe -NoP -W Hidden -EncodedCommand ...
4812  3904  CORP\\m.patel  svch0st_upd.exe --silent   [!] SUSPECT RAT
6128  1840  CORP\\m.patel  explorer.exe (injected thread from PID 4812)`;
  }
  if (lower === 'ss' || lower.startsWith('ss ') || lower === 'netstat' || lower.startsWith('netstat ')) {
    return `[SIMULATED SOCKETS — FIN-WKS-042]
Proto  Local Address         Foreign Address       State        PID/Program
TCP    10.14.22.105:51842    198.51.100.42:4443    ESTABLISHED  4812/svch0st_upd.exe [!] C2
TCP    10.14.22.105:51910    10.14.22.14:445       TIME_WAIT    4812/svch0st_upd.exe [!] SMB probe
TCP    10.14.22.105:49670    192.0.2.15:443        ESTABLISHED  2210/ledger_agent.exe`;
  }
  if (lower.startsWith('burp')) {
    return `[SIMULATED BURP PROXY SUMMARY — Open "Burp Proxy / Repeater" tab for raw HTTP]
1. POST sync-edge.cobalt-relay.example:4443/api/v2/beacon  [CRITICAL] C2 heartbeat + Base64 field
2. GET  portal.corp.example/api/users?search=patel         [HIGH]     CORS wildcard (*), missing CSP/HSTS/HttpOnly`;
  }
  if (lower.startsWith('nmap') && lower.includes('198.51.100.42')) {
    return `Starting Nmap 7.95 ( https://nmap.org ) — LAB SIMULATION
Nmap scan report for 198.51.100.42
Host is up (0.038s latency).
PORT     STATE    SERVICE        VERSION
22/tcp   filtered ssh            drop-policy
4443/tcp open     ssl/https-alt  Quasar-style RAT C2 (self-signed CN=sync-edge.cobalt-relay.example)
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
    return `[SIMULATED PCAP]
  1 0.000000 10.14.22.105 -> 10.14.22.2    DNS  sync-edge.cobalt-relay.example (A)
  3 0.041902 10.14.22.105 -> 203.0.113.77  HTTP GET /stage.ps1 [PowerShell/5.1]
  7 0.292884 10.14.22.105 -> 198.51.100.42 RAT  {"op":"HELLO","pid":4812,"key":"0x5A"}
  8 0.331044 198.51.100.42 -> 10.14.22.105 RAT  TASK: reg_persist (WinTelemetrySync)
  9 4.112090 10.14.22.105 -> 10.14.22.14   SMB  Negotiate \\\\10.14.22.14\\IPC$`;
  }
  if (lower.includes('volatility')) {
    return `[SIMULATED VOLATILITY 3] malfind + netscan
PID   Process          VAD Start     Protection               Tag
4812  svch0st_upd.exe  0x01a40000    PAGE_EXECUTE_READWRITE   MZ_IN_RAM (Entropy 7.42)
6128  explorer.exe     0x7ff9001200  PAGE_EXECUTE_READWRITE   Injected by PID 4812
ACTIVE SOCKET: 10.14.22.105:51842 -> 198.51.100.42:4443 ESTABLISHED (PID 4812)`;
  }
  if (lower.startsWith('yara')) {
    return `[SIMULATED YARA MATCH] DarkLedger_QuasarRAT_2026  svch0st_upd.exe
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
SimLabel: Simulated Relay (ASN-64512) | Domain Age: 4 days`;
  }
  if (lower.startsWith('strings')) {
    return `Global\\QL_RAT_2026_MUTEX
HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync
c3luYy1lZGdlLmNvYmFsdC1yZWxheS5leGFtcGxl
/api/v2/beacon
update_helper.dll`;
  }
  if (lower === 'status') {
    return `[INC-2026-0419 · SIMULATED] Host: FIN-WKS-042 | Implant: svch0st_upd.exe (4812) | C2: sync-edge.cobalt-relay.example:4443`;
  }
  return `Simulated browser shell: "${cmd.split(/\s+/)[0]}" isn't in the lab command set. Type "help" to see supported commands (for real Linux, use Termux or Docker).`;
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
          <div style={{ fontSize: 12, color: 'var(--text-secondary)', padding: '8px 12px', borderRadius: 8, background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}>
            <strong>Simulated browser shell</strong> — commands replay INC-2026-0419 lab output only. For real Linux tools (<code>nmap</code>, <code>apt</code>, sockets), use <strong>Termux</strong> on Android or <code>docker compose --profile full</code> on PC.
          </div>
          <div className="toolbar">
            {['nmap 10.14.22.105', 'tshark -r incident.pcap', 'grep 4812', 'burp', 'volatility malfind', 'yara scan svch0st_upd', 'ip a', 'ps'].map((q) => (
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
              <span className="badge badge-ok" style={{ fontSize: 12 }}>SANDBOXED</span>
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
              <div key={f.name} style={{ padding: 10, borderRadius: 8, border: '1px solid var(--border-subtle)', background: 'var(--v2-inset)' }}>
                <div className="flex-between">
                  <strong style={{ fontSize: 13 }}>{f.name}</strong>
                  <span className={`badge ${f.sev === 'CRITICAL' ? 'badge-critical' : f.sev === 'HIGH' ? 'badge-high' : 'badge-medium'}`}>{f.sev}</span>
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>{f.detail}</div>
                <div style={{ fontSize: 12, color: 'var(--emerald)', marginTop: 3 }}>Fix: {f.fix}</div>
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
              <label className="mono text-muted" style={{ fontSize: 12 }}>Authorized Domain:</label>
              <input
                className="input mono"
                style={{ maxWidth: 280 }}
                value={osintDomain}
                onChange={(e) => setOsintDomain(e.target.value)}
                placeholder="yourdomain.example"
              />
              <span className="text-muted" style={{ fontSize: 12 }}>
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
                  <pre className="code-block" style={{ fontSize: 12, color: 'var(--cyan)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                    {built}
                  </pre>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{d.why}</div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
