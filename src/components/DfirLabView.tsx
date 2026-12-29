import { useEffect, useMemo, useState } from 'react';
import {
  Microscope,
  Radio,
  HardDrive,
  ShieldAlert,
  Cpu,
  Code,
  Wand2,
  Copy,
  Check,
  ArrowUpRight,
  Search,
} from 'lucide-react';
import {
  buildHexDumpLines,
  decodeBase64,
  decodeHex,
  decodeRot13,
  decodeUrl,
  encodeBase64,
  encodeHex,
  extractAsciiStrings,
  extractIocs,
  sha256Hex,
  xorBruteForce,
  xorDecode,
  type XorCandidate,
} from '../utils/cryptoLab';
import {
  DISK_ARTIFACTS,
  GHIDRA_DECOMPILED,
  GHIDRA_XOR_PAYLOAD,
  PCAP_PACKETS,
  SANDBOX_TREE,
  VT_REPORTS,
} from '../data/incidentData';

export type DfirTab = 'cyberchef' | 'wireshark' | 'ftk' | 'vt' | 'sandbox' | 'ghidra';

interface DfirLabViewProps {
  incomingPayload: { value: string; hint?: string; nonce: number } | null;
}

const CHEF_PRESETS = [
  { label: 'App Log B64 (C2)', hint: 'Click Base64 Decode', value: 'c3luYy1lZGdlLmNvYmFsdC1yZWxheS5leGFtcGxl' },
  { label: 'Beacon URL B64', hint: 'Click Base64 Decode', value: 'aHR0cHM6Ly9zeW5jLWVkZ2UuY29iYWx0LXJlbGF5LmV4YW1wbGU6NDQ0My9hcGkvdjIvYmVhY29u' },
  { label: 'PS UTF-16LE B64', hint: 'Click PS UTF-16LE Decode', value: 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwAyADAAMwAuADAALgAxADEAMwAuADcANwA6ADgANAA0ADMALwBzAHQAYQBnAGUALgBwAHMAMQAnACkA' },
  { label: 'Hex C2 Buffer', hint: 'Click Hex Decode', value: '73 79 6E 63 2D 65 64 67 65 2E 63 6F 62 61 6C 74 2D 72 65 6C 61 79 2E 65 78 61 6D 70 6C 65' },
  { label: 'Ghidra XOR 0x5A', hint: 'Click XOR Brute-Force or Key 0x5A', value: GHIDRA_XOR_PAYLOAD },
];

export function DfirLabView({ incomingPayload }: DfirLabViewProps) {
  const [tab, setTab] = useState<DfirTab>('cyberchef');

  // CyberChef state
  const [chefInput, setChefInput] = useState(CHEF_PRESETS[0].value);
  const [chefOutput, setChefOutput] = useState('');
  const [chefOpLabel, setChefOpLabel] = useState('Ready — pick an operation');
  const [xorKey, setXorKey] = useState('0x5A');
  const [xorResults, setXorResults] = useState<XorCandidate[]>([]);
  const [stringsOut, setStringsOut] = useState<string[]>([]);
  const [copied, setCopied] = useState(false);

  // Wireshark state
  const [pcapFilter, setPcapFilter] = useState('');
  const [selectedPktNo, setSelectedPktNo] = useState(7);

  // VT state
  const [vtSearch, setVtSearch] = useState('');

  useEffect(() => {
    if (incomingPayload) {
      setTab('cyberchef');
      setChefInput(incomingPayload.value);
      setChefOutput('');
      setXorResults([]);
      setStringsOut([]);
      setChefOpLabel(incomingPayload.hint ? `Loaded from log — Hint: ${incomingPayload.hint}` : 'Loaded payload from telemetry');
    }
  }, [incomingPayload]);

  const filteredPackets = useMemo(() => {
    const q = pcapFilter.trim().toLowerCase();
    if (!q) return PCAP_PACKETS;
    return PCAP_PACKETS.filter(
      (p) =>
        p.protocol.toLowerCase().includes(q) ||
        p.src.toLowerCase().includes(q) ||
        p.dst.toLowerCase().includes(q) ||
        p.info.toLowerCase().includes(q) ||
        p.payloadText.toLowerCase().includes(q)
    );
  }, [pcapFilter]);

  const selectedPkt = PCAP_PACKETS.find((p) => p.no === selectedPktNo) ?? PCAP_PACKETS[0];
  const hexLines = useMemo(
    () => buildHexDumpLines(selectedPkt.hexPayload ?? selectedPkt.payloadText, Boolean(selectedPkt.hexPayload)),
    [selectedPkt]
  );

  const detectedIocs = useMemo(() => extractIocs(chefOutput || chefInput), [chefOutput, chefInput]);

  const runOp = async (op: string) => {
    setXorResults([]);
    setStringsOut([]);
    switch (op) {
      case 'b64dec':
        setChefOutput(decodeBase64(chefInput, false));
        setChefOpLabel('From Base64 (UTF-8)');
        break;
      case 'b64ps':
        setChefOutput(decodeBase64(chefInput, true));
        setChefOpLabel('From Base64 (UTF-16LE PowerShell)');
        break;
      case 'b64enc':
        setChefOutput(encodeBase64(chefInput));
        setChefOpLabel('To Base64');
        break;
      case 'hexdec':
        setChefOutput(decodeHex(chefInput));
        setChefOpLabel('From Hex');
        break;
      case 'hexenc':
        setChefOutput(encodeHex(chefInput));
        setChefOpLabel('To Hex');
        break;
      case 'xor':
        setChefOutput(xorDecode(chefInput, xorKey));
        setChefOpLabel(`XOR Decode (key=${xorKey})`);
        break;
      case 'xorbf': {
        const res = xorBruteForce(chefInput, 6);
        setXorResults(res);
        setChefOutput(res[0]?.output ?? '[Error] Provide hex bytes to brute-force single-byte XOR keys.');
        setChefOpLabel(res[0] ? `XOR Brute-Force Best Hit: ${res[0].keyHex}` : 'XOR Brute-Force');
        break;
      }
      case 'rot13':
        setChefOutput(decodeRot13(chefInput));
        setChefOpLabel('ROT13');
        break;
      case 'url':
        setChefOutput(decodeUrl(chefInput));
        setChefOpLabel('URL Decode');
        break;
      case 'strings': {
        const s = extractAsciiStrings(chefInput, 4);
        setStringsOut(s);
        setChefOutput(s.join('\n'));
        setChefOpLabel(`ASCII strings extracted (${s.length})`);
        break;
      }
      case 'sha256':
        setChefOutput(await sha256Hex(chefInput));
        setChefOpLabel('SHA-256 Digest');
        break;
    }
  };

  const sendToChef = (val: string, label: string) => {
    setChefInput(val);
    setChefOutput('');
    setXorResults([]);
    setChefOpLabel(label);
    setTab('cyberchef');
  };

  const copyOut = () => {
    navigator.clipboard?.writeText(chefOutput || chefInput).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const filteredVt = VT_REPORTS.filter((r) => {
    const q = vtSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      r.indicator.toLowerCase().includes(q) ||
      r.type.toLowerCase().includes(q) ||
      r.family.toLowerCase().includes(q) ||
      r.tags.some((t) => t.toLowerCase().includes(q))
    );
  });

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Microscope size={21} className="text-amber" />
            Interactive DFIR &amp; Malware Analysis Lab
          </h1>
          <p className="view-subtitle">
            Client-side CyberChef &amp; strings decoder, Wireshark Hex/ASCII packet inspector, disk carving, VT, ANY.RUN &amp; Ghidra.
          </p>
        </div>
      </div>

      <div className="tab-strip" role="tablist">
        <button className={`tab-btn ${tab === 'cyberchef' ? 'active-amber' : ''}`} onClick={() => setTab('cyberchef')}>
          <Wand2 size={14} /> CyberChef &amp; strings
        </button>
        <button className={`tab-btn ${tab === 'wireshark' ? 'active' : ''}`} onClick={() => setTab('wireshark')}>
          <Radio size={14} /> Wireshark PCAP
        </button>
        <button className={`tab-btn ${tab === 'ftk' ? 'active-emerald' : ''}`} onClick={() => setTab('ftk')}>
          <HardDrive size={14} /> FTK / Autopsy
        </button>
        <button className={`tab-btn ${tab === 'vt' ? 'active-red' : ''}`} onClick={() => setTab('vt')}>
          <ShieldAlert size={14} /> VirusTotal
        </button>
        <button className={`tab-btn ${tab === 'sandbox' ? 'active-coral' : ''}`} onClick={() => setTab('sandbox')}>
          <Cpu size={14} /> ANY.RUN / VMware
        </button>
        <button className={`tab-btn ${tab === 'ghidra' ? 'active' : ''}`} onClick={() => setTab('ghidra')}>
          <Code size={14} /> Ghidra Decompiler
        </button>
      </div>

      {/* ── TAB 1: CYBERCHEF ── */}
      {tab === 'cyberchef' && (
        <div className="col" style={{ gap: 14 }}>
          <div className="card">
            <div className="flex-between" style={{ marginBottom: 10 }}>
              <span className="card-title" style={{ margin: 0 }}>Quick Lab Presets</span>
              <span className="badge badge-cyan">{chefOpLabel}</span>
            </div>
            <div className="toolbar" style={{ marginBottom: 12 }}>
              {CHEF_PRESETS.map((p) => (
                <button
                  key={p.label}
                  className="btn btn-sm"
                  onClick={() => {
                    setChefInput(p.value);
                    setChefOutput('');
                    setXorResults([]);
                    setChefOpLabel(p.hint);
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="grid-2">
              <div className="col">
                <label className="mono text-muted" style={{ fontSize: 12 }}>INPUT (OBFUSCATED PAYLOAD / BYTES)</label>
                <textarea
                  id="chef-input"
                  className="textarea"
                  rows={7}
                  value={chefInput}
                  onChange={(e) => setChefInput(e.target.value)}
                  placeholder="Paste Base64, Hex, XOR bytes, PowerShell -EncodedCommand, or binary text..."
                />
              </div>
              <div className="col">
                <div className="flex-between">
                  <label className="mono text-muted" style={{ fontSize: 12 }}>OUTPUT (DECODED ARTIFACT)</label>
                  <button className="btn btn-sm" style={{ padding: '2px 7px' }} onClick={copyOut}>
                    {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <textarea
                  id="chef-output"
                  className="textarea"
                  rows={7}
                  readOnly
                  style={{ color: 'var(--emerald)', borderColor: chefOutput ? 'var(--emerald-border)' : undefined }}
                  value={chefOutput}
                  placeholder="Run any recipe below to decode locally..."
                />
              </div>
            </div>

            <div className="toolbar" style={{ marginTop: 12 }}>
              <button id="chef-b64dec" className="btn btn-cyan btn-sm" onClick={() => runOp('b64dec')}>Base64 Decode</button>
              <button className="btn btn-cyan btn-sm" onClick={() => runOp('b64ps')}>PS UTF-16LE Decode</button>
              <button className="btn btn-sm" onClick={() => runOp('hexdec')}>Hex Decode</button>
              <button className="btn btn-amber btn-sm" onClick={() => runOp('xorbf')}>XOR Brute-Force</button>
              <div className="flex-row" style={{ gap: 4 }}>
                <input
                  className="input mono"
                  style={{ width: 72, padding: '4px 7px', fontSize: 12 }}
                  value={xorKey}
                  onChange={(e) => setXorKey(e.target.value)}
                  aria-label="XOR key"
                />
                <button className="btn btn-amber btn-sm" onClick={() => runOp('xor')}>XOR Key</button>
              </div>
              <button className="btn btn-emerald btn-sm" onClick={() => runOp('strings')}>ASCII strings</button>
              <button className="btn btn-sm" onClick={() => runOp('rot13')}>ROT13</button>
              <button className="btn btn-sm" onClick={() => runOp('url')}>URL Decode</button>
              <button className="btn btn-sm" onClick={() => runOp('sha256')}>SHA-256</button>
              <button className="btn btn-sm" onClick={() => runOp('b64enc')}>To Base64</button>
              <button className="btn btn-sm" onClick={() => runOp('hexenc')}>To Hex</button>
            </div>
          </div>

          {xorResults.length > 0 && (
            <div className="card">
              <div className="card-title text-amber">Top Single-Byte XOR Brute-Force Candidates</div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>Key</th><th>Readability Score</th><th>Decoded Preview</th></tr></thead>
                  <tbody>
                    {xorResults.map((c, idx) => (
                      <tr key={c.keyHex} className={idx === 0 ? 'selected' : ''}>
                        <td className="mono text-amber" style={{ fontWeight: 700 }}>{c.keyHex}</td>
                        <td className="mono">{c.score}</td>
                        <td className="mono" style={{ color: idx === 0 ? 'var(--emerald)' : 'var(--text-secondary)', wordBreak: 'break-all' }}>
                          {c.output}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {stringsOut.length > 0 && (
            <div className="card">
              <div className="card-title text-emerald">Extracted Printable Strings ({stringsOut.length})</div>
              <div className="code-block" style={{ maxHeight: 200 }}>{stringsOut.join('\n')}</div>
            </div>
          )}

          <div className="card">
            <div className="card-title">Auto-Extracted IOCs</div>
            <div className="flex-row" style={{ gap: 8 }}>
              {detectedIocs.domains.map((d) => <span key={d} className="badge badge-critical">DOMAIN: {d}</span>)}
              {detectedIocs.ips.map((i) => <span key={i} className="badge badge-high">IP: {i}</span>)}
              {detectedIocs.urls.map((u) => <span key={u} className="badge badge-medium">URL: {u}</span>)}
              {detectedIocs.registry.map((r) => <span key={r} className="badge badge-cyan">REG: {r}</span>)}
              {!detectedIocs.domains.length && !detectedIocs.ips.length && !detectedIocs.urls.length && !detectedIocs.registry.length && (
                <span className="text-muted" style={{ fontSize: 12 }}>Decode a payload above to auto-highlight domains, IPs, URLs &amp; registry artifacts.</span>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ── TAB 2: WIRESHARK ── */}
      {tab === 'wireshark' && (
        <div className="col" style={{ gap: 14 }}>
          <div className="card" style={{ padding: 12 }}>
            <div className="toolbar">
              <div style={{ position: 'relative', flex: '1 1 260px' }}>
                <Search size={14} style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                <input
                  className="input mono"
                  style={{ paddingLeft: 32 }}
                  placeholder="Display filter (e.g. rat, dns, tls, http, smb, 198.51.100.42)"
                  value={pcapFilter}
                  onChange={(e) => setPcapFilter(e.target.value)}
                />
              </div>
              {['', 'rat', 'dns', 'http', 'smb'].map((f) => (
                <button key={f || 'all'} className="btn btn-sm" onClick={() => setPcapFilter(f)}>
                  {f || 'All'}
                </button>
              ))}
            </div>
          </div>

          <div className="table-wrap" style={{ maxHeight: 300 }}>
            <table className="data-table">
              <thead>
                <tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Proto</th><th>Len</th><th>Info</th></tr>
              </thead>
              <tbody>
                {filteredPackets.map((pkt) => (
                  <tr
                    key={pkt.no}
                    onClick={() => setSelectedPktNo(pkt.no)}
                    style={{ cursor: 'pointer' }}
                    className={`${selectedPkt.no === pkt.no ? 'selected' : ''} ${pkt.suspicious ? 'row-alert' : ''}`}
                  >
                    <td className="mono">{pkt.no}</td>
                    <td className="mono text-muted">{pkt.time}</td>
                    <td className="mono">{pkt.src}</td>
                    <td className="mono">{pkt.dst}</td>
                    <td>
                      <span className={`badge ${pkt.protocol === 'RAT' ? 'badge-critical' : pkt.protocol === 'DNS' ? 'badge-cyan' : pkt.protocol === 'HTTP' ? 'badge-medium' : pkt.protocol === 'SMB' ? 'badge-high' : 'badge'}`}>
                        {pkt.protocol}
                      </span>
                    </td>
                    <td className="mono">{pkt.len}</td>
                    <td style={{ color: pkt.suspicious ? 'var(--text-primary)' : 'var(--text-secondary)' }}>{pkt.info}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="grid-2">
            <div className="card">
              <div className="flex-between" style={{ marginBottom: 8 }}>
                <span className="card-title" style={{ margin: 0 }}>Packet #{selectedPkt.no} Protocol Dissection</span>
                {selectedPkt.hexPayload && (
                  <button
                    className="btn btn-sm btn-amber"
                    onClick={() => sendToChef(selectedPkt.hexPayload!, `Packet #${selectedPkt.no} Hex Frame — try Hex Decode`)}
                  >
                    {selectedPkt.chefLabel ?? 'Open in CyberChef'} <ArrowUpRight size={12} />
                  </button>
                )}
              </div>
              <div className="col" style={{ gap: 6 }}>
                {selectedPkt.layers.map((layer) => (
                  <div
                    key={layer.name}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 6,
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--v2-inset)',
                      fontSize: 12,
                    }}
                  >
                    <strong className="mono text-cyan">{layer.name}:</strong>{' '}
                    <span className="text-secondary">{layer.detail}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <div className="card-title">Raw Hex / ASCII Byte Dump</div>
              <div className="hex-dump">
                <div className="hex-off">{hexLines.map((l) => l.offset).join('\n')}</div>
                <div className="hex-bytes">{hexLines.map((l) => l.hex).join('\n')}</div>
                <div className="hex-ascii">{hexLines.map((l) => l.ascii).join('\n')}</div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ── TAB 3: FTK / AUTOPSY ── */}
      {tab === 'ftk' && (
        <div className="card">
          <div className="flex-between" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="card-title" style={{ margin: 0 }}>FTK Imager &amp; Autopsy — Carved Disk Image (E01)</h2>
              <p className="view-subtitle" style={{ margin: 0 }}>
                Image: FIN-WKS-042_NVMe0.E01 · Write-Blocked · Deleted droppers recovered from $MFT unallocated clusters.
              </p>
            </div>
            <span className="badge badge-ok">Chain of Custody Verified</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>Artifact Path / Registry Key</th><th>Status</th><th>Size / Entropy</th><th>SHA-256 / Metadata</th><th>Forensic Note</th></tr></thead>
              <tbody>
                {DISK_ARTIFACTS.map((art) => (
                  <tr key={art.path} className={art.severity === 'CRITICAL' ? 'row-alert' : 'row-warn'}>
                    <td className="mono" style={{ color: 'var(--text-primary)', wordBreak: 'break-all', minWidth: 230 }}>{art.path}</td>
                    <td><span className={`badge ${art.severity === 'CRITICAL' ? 'badge-critical' : art.severity === 'HIGH' ? 'badge-high' : 'badge-medium'}`}>{art.status}</span></td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>{art.size}<br /><span className="text-muted">H={art.entropy}</span></td>
                    <td className="mono" style={{ fontSize: 12, wordBreak: 'break-all', maxWidth: 190 }}>{art.sha256}</td>
                    <td style={{ minWidth: 200 }}>{art.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ── TAB 4: VIRUSTOTAL ── */}
      {tab === 'vt' && (
        <div className="col" style={{ gap: 12 }}>
          <div className="card" style={{ padding: 12 }}>
            <input
              className="input mono"
              placeholder="Lookup simulated hash, IP, domain or family (e.g. 198.51.100.42, Quasar, cobalt-relay)..."
              value={vtSearch}
              onChange={(e) => setVtSearch(e.target.value)}
            />
          </div>
          <div className="grid-3">
            {filteredVt.map((rep) => (
              <div key={rep.indicator} className="card col">
                <div className="flex-between">
                  <span className={`badge ${rep.verdict === 'MALICIOUS' ? 'badge-critical' : 'badge-medium'}`}>
                    {rep.verdict} · {rep.score}
                  </span>
                  <span className="mono text-muted" style={{ fontSize: 12 }}>{rep.type}</span>
                </div>
                <div className="meter">
                  <span style={{ width: `${rep.ratio}%`, background: rep.verdict === 'MALICIOUS' ? 'var(--crimson)' : 'var(--amber)' }} />
                </div>
                <div className="mono" style={{ fontSize: 12, color: 'var(--text-primary)', wordBreak: 'break-all' }}>{rep.indicator}</div>
                <div style={{ fontSize: 12.5, fontWeight: 700, color: 'var(--coral)' }}>{rep.family}</div>
                <div className="flex-row" style={{ gap: 4 }}>
                  {rep.tags.map((t) => <span key={t} className="badge" style={{ fontSize: 12 }}>{t}</span>)}
                </div>
                <div className="col" style={{ gap: 4, marginTop: 4 }}>
                  {rep.engines.map((e) => (
                    <div key={e.name} className="flex-between" style={{ fontSize: 12, borderTop: '1px solid var(--border-subtle)', paddingTop: 4 }}>
                      <span className="text-muted">{e.name}</span>
                      <span className="mono" style={{ color: /undetected|pending/i.test(e.result) ? 'var(--amber)' : 'var(--v2-attacker)' }}>
                        {e.result}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── TAB 5: ANY.RUN / VMWARE SANDBOX ── */}
      {tab === 'sandbox' && (
        <div className="card">
          <div className="flex-between" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="card-title" style={{ margin: 0 }}>ANY.RUN &amp; VMware Isolated Sandbox — Dynamic Process Tree</h2>
              <p className="view-subtitle" style={{ margin: 0 }}>
                Detonated in disposable air-gapped Windows 11 snapshot (sim-only, no host execution).
              </p>
            </div>
            <span className="badge badge-critical">Threat Score: 96 / 100</span>
          </div>
          <div className="col" style={{ gap: 8 }}>
            {SANDBOX_TREE.map((node, i) => (
              <div
                key={i}
                style={{
                  marginLeft: node.depth * 18,
                  padding: '10px 12px',
                  borderRadius: 8,
                  border: `1px solid ${node.sev === 'CRITICAL' ? 'var(--crimson-border)' : node.sev === 'HIGH' ? 'var(--coral-border)' : 'var(--border-subtle)'}`,
                  background: node.sev === 'CRITICAL' ? 'rgba(255,46,91,0.06)' : 'var(--v2-inset)',
                }}
              >
                <div className="flex-between">
                  <div className="flex-row">
                    <span className="mono text-cyan" style={{ fontSize: 12, fontWeight: 700 }}>PID {node.pid}</span>
                    <strong className="mono" style={{ fontSize: 12.5 }}>{node.name}</strong>
                  </div>
                  <span className={`badge ${node.sev === 'CRITICAL' ? 'badge-critical' : node.sev === 'HIGH' ? 'badge-high' : node.sev === 'MEDIUM' ? 'badge-medium' : 'badge-low'}`}>
                    {node.tag}
                  </span>
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>{node.detail}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── TAB 6: GHIDRA ── */}
      {tab === 'ghidra' && (
        <div className="card">
          <div className="flex-between" style={{ marginBottom: 10 }}>
            <div>
              <h2 className="card-title" style={{ margin: 0 }}>Ghidra Decompiler — DarkLedger.BeaconClient::InitConfig()</h2>
              <p className="view-subtitle" style={{ margin: 0 }}>
                Static reverse engineering exposes the XOR-masked C2 host array (`key = 0x5A`), port `0x115b` (4443), and persistence key.
              </p>
            </div>
            <button
              className="btn btn-amber btn-sm"
              onClick={() => sendToChef(GHIDRA_XOR_PAYLOAD, 'Ghidra enc_c2_host[] — click XOR Brute-Force or Key 0x5A')}
            >
              Send XOR Array to CyberChef <ArrowUpRight size={13} />
            </button>
          </div>
          <pre className="code-block" style={{ color: '#c7f9cc' }}>{GHIDRA_DECOMPILED}</pre>
        </div>
      )}
    </div>
  );
}
