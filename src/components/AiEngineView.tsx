import { useEffect, useState } from 'react';
import { Sparkles, Send, Copy, Check, ShieldCheck, KeyRound, Cpu, Trash2, AlertTriangle } from 'lucide-react';
import { GHIDRA_DECOMPILED, KILL_CHAIN_STAGES, PCAP_PACKETS, SIEM_LOGS } from '../data/incidentData';

interface ChatMsg {
  role: 'user' | 'assistant';
  source: string;
  text: string;
}

const DEFENSIVE_SYSTEM_PROMPT =
  'You are Sentinel AI, a relentless senior Defensive SOC, DFIR, Threat-Hunting, and Security Architecture analyst ' +
  'inside BlueTeam Workbench. Be deeply analytical, direct, and structured — cite exact PIDs, ports, IPs, hashes, ' +
  'timestamps, MITRE ATT&CK IDs, and CIS/OWASP/NIST controls. Produce ready-to-use Sigma/YARA rules, containment ' +
  'checklists, and root-cause timelines. Strictly remain defensive and authorized: refuse requests to create malware, ' +
  'automate attacks, weaponize exploits, or bypass security/safety controls.';

const MODELS = [
  { id: 'gemini-3.5-flash-lite', label: 'gemini-3.5-flash-lite (Fast / Free Tier)' },
  { id: 'gemini-helium', label: 'gemini-helium (Default General)' },
  { id: 'gemini-4-carbon', label: 'gemini-4-carbon (Deep Security Audit)' },
];

const CONTEXT_BUNDLES = {
  siem: {
    label: 'SIEM Alerts',
    build: () =>
      SIEM_LOGS.filter((l) => l.severity === 'CRITICAL' || l.severity === 'HIGH')
        .map((l) => `[${l.id}] ${l.ts} ${l.feed.toUpperCase()} ${l.severity} ${l.host}: ${l.summary} | ${l.raw}`)
        .join('\n'),
  },
  killchain: {
    label: 'Kill-Chain Gaps',
    build: () =>
      KILL_CHAIN_STAGES.map(
        (s) => `${s.phase} (${s.mitre}) | Red: ${s.redTitle} | Blue: ${s.blueStatus} — ${s.telemetryGap}`
      ).join('\n'),
  },
  pcap: {
    label: 'PCAP Handshake',
    build: () =>
      PCAP_PACKETS.filter((p) => p.suspicious)
        .map((p) => `#${p.no} ${p.src} -> ${p.dst} [${p.protocol}] ${p.info} | ${p.payloadText}`)
        .join('\n'),
  },
  ghidra: {
    label: 'Ghidra Code',
    build: () => GHIDRA_DECOMPILED,
  },
};

const PLAYBOOKS: Array<{ id: string; title: string; prompt: string }> = [
  {
    id: 'correlate',
    title: 'Correlate Full Attack Chain',
    prompt: 'Correlate the telemetry into a minute-by-minute root-cause timeline connecting delivery, PID 4812, persistence, C2, and cloud token replay.',
  },
  {
    id: 'sigma_yara',
    title: 'Generate Sigma & YARA Rules',
    prompt: 'Write one production-quality Sigma rule and one YARA rule to detect svch0st_upd.exe, WinTelemetrySync, Global\\QL_RAT_2026_MUTEX, and the XOR 0x5A C2 beacon.',
  },
  {
    id: 'contain',
    title: 'Containment & Hardening Plan',
    prompt: 'Give a prioritized P1/P2 containment and eradication checklist for FIN-WKS-042, DC-01, and M365, mapped to CIS/NIST controls.',
  },
  {
    id: 'decode_explain',
    title: 'Explain Obfuscation & C2',
    prompt: 'Break down the exact obfuscation techniques used in the PowerShell cradle, custom app logs, and Ghidra XOR 0x5A byte array, and how to catch them automatically.',
  },
  {
    id: 'exec_brief',
    title: 'Executive Incident Report',
    prompt: 'Draft a crisp executive incident brief covering impact, containment status, root cause, blind spots discovered, and top 3 investments to close the gaps.',
  },
];

function offlineAnalystReply(prompt: string): string {
  const p = prompt.toLowerCase();
  if (p.includes('sigma') || p.includes('yara')) {
    return `[OFFLINE ANALYST ENGINE — Connect Gemini API key for custom live generation]

### YARA Rule: DarkLedger_QuasarRAT_2026
\`\`\`yara
rule DarkLedger_QuasarRAT_2026 {
  meta:
    author = "BlueTeam Workbench"
    description = "Detects Quasar-style RAT artifacts from INC-2026-0419"
    severity = "critical"
  strings:
    $mutex  = "Global\\\\QL_RAT_2026_MUTEX" ascii wide
    $runkey = "WinTelemetrySync" ascii wide
    $name   = "svch0st_upd.exe" ascii wide nocase
    $xor_c2 = { 29 23 34 39 77 3F 3E 3D 3F 74 39 35 38 3B 36 2E }
  condition:
    uint16(0) == 0x5A4D and (2 of them)
}
\`\`\`

### Sigma Rule: Masqueraded AppData Run-Key Persistence
\`\`\`yaml
title: Suspicious Telemetry Run Key from User AppData
status: experimental
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\'
    Details|contains|all:
      - '\\AppData\\Roaming\\'
      - 'svch0st'
  condition: selection
level: critical
tags: [attack.persistence, attack.t1547.001, attack.t1036.005]
\`\`\``;
  }
  if (p.includes('contain') || p.includes('hardening')) {
    return `[OFFLINE ANALYST ENGINE]

### P1 — Immediate Containment (0–15 min)
1. **Quarantine Endpoint:** Isolate \`FIN-WKS-042\` (\`10.14.22.105\`) via EDR network isolation (do NOT power off before capturing volatile RAM).
2. **Block C2 & Staging Egress:** Sinkhole \`sync-edge.cobalt-relay.example\` and block \`198.51.100.42:4443\` + \`203.0.113.77:8443\` on \`FW-EDGE-01\`.
3. **Revoke Cloud Sessions:** Invalidate all M365/GitHub refresh tokens & rotate credentials for \`m.patel\`.
4. **Eradicate Persistence:** Remove \`HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync\` and scheduled task \`\\Microsoft\\Windows\\EdgeSync\\TelemetryTask\`.

### P2 — Structural Gap Closure (CIS / NIST)
- Enable **PowerShell Script Block Logging (EID 4104)** & Constrained Language Mode (\`CIS 8.5\`).
- Deploy **NXLog + \`backend/parse_logs.py\`** ETL to eliminate blind spots in raw custom app logs.
- Switch M365 audit pulls from 14-min polling to streaming webhooks (\`NIST DE.CM-1\`).
- Enforce **SMBv3 & LDAP signing** on \`DC-01\` (\`10.14.22.14\`).`;
  }
  if (p.includes('obfuscat') || p.includes('xor') || p.includes('decode')) {
    return `[OFFLINE ANALYST ENGINE]

### De-Obfuscation Breakdown
1. **PowerShell UTF-16LE Base64 (\`SYS-202\`):** Hidden download cradle fetches \`https://203.0.113.77:8443/stage.ps1\` straight into memory.
2. **Custom App Log Base64 (\`APP-302\` / \`APP-303\`):** Plain Base64 wraps \`sync-edge.cobalt-relay.example\` and \`/api/v2/beacon\` inside noisy non-standard text so keyword SIEM rules miss it.
3. **Ghidra Single-Byte XOR (\`0x5A\`):** \`enc_c2_host[30]\` masks every byte with \`0x5A\` to evade static AV string scans while decoding in RAM at runtime.

**Detection Fix:** Add automated Base64/entropy extraction inside \`backend/parse_logs.py\`, monitor PowerShell \`-Enc\` flags, and alert on outbound TLS SNIs with young domains + JA3 anomalies.`;
  }
  if (p.includes('executive') || p.includes('report')) {
    return `[OFFLINE ANALYST ENGINE]

### Executive Brief — INC-2026-0419 (Operation Quiet Ledger)
- **Impact:** One finance workstation (\`FIN-WKS-042\`) compromised via phishing LNK; 42 SharePoint finance files downloaded using a replayed OAuth token before containment. Lateral SMB probe to \`DC-01\` was detected.
- **Root Cause:** Unblocked non-standard egress (\`TCP/4443\`), disabled PowerShell 4104 logging, unparsed custom app telemetry, and 14-minute cloud audit lag.
- **Status:** IOCs identified (\`svch0st_upd.exe\` PID \`4812\`, \`sync-edge.cobalt-relay.example\`, \`WinTelemetrySync\`). Ready for containment sign-off.
- **Top 3 Investments:** (1) Streaming cloud audit ingestion, (2) Egress port allowlisting + TLS JA3 monitoring, (3) Automated ASR + PowerShell 4104 enforcement.`;
  }
  return `[OFFLINE ANALYST ENGINE — Connect your free Gemini 3.5 API key above for open-ended reasoning]

### Correlated Attack Timeline (INC-2026-0419)
- **08:12:04 UTC** — \`Q3_Invoice_Reconcile.pdf.lnk\` spawns hidden PowerShell (\`PID 3904\`) pulling \`stage.ps1\` from \`203.0.113.77:8443\`.
- **08:14:21 UTC** — Unsigned Quasar/DarkLedger implant \`svch0st_upd.exe\` (**PID 4812**) executes from AppData Roaming; original dropper deleted.
- **08:16:02 UTC** — Persistence installed: \`HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync\` + scheduled task \`TelemetryTask\`.
- **08:18:12–08:18:45 UTC** — \`FW-EDGE-01\` blocks legacy \`TCP/6667\` (false comfort!) while **TCP/4443** beacon connects to \`sync-edge.cobalt-relay.example\` (\`198.51.100.42\`).
- **08:23:11–08:23:44 UTC** — LSASS read (\`Sysmon EID-10\`), OAuth refresh token replay, 42 SharePoint finance files pulled (masked **14 minutes** by cloud API lag), and SMB/445 probe to \`DC-01\`.

**Next Step:** Configure \`GEMINI_API_KEY\` on the backend (or paste a session-only key into the password field) to run live \`gemini-3.5-flash-lite\` reasoning across any telemetry you select.`;
}

function extractRestText(data: Record<string, unknown>): string {
  const steps = Array.isArray(data.steps) ? (data.steps as Array<Record<string, unknown>>) : [];
  const chunks: string[] = [];
  for (let i = steps.length - 1; i >= 0; i--) {
    const step = steps[i];
    if (step.type !== 'model_output') {
      if (chunks.length) break;
      continue;
    }
    const content = Array.isArray(step.content) ? (step.content as Array<Record<string, unknown>>) : [];
    const texts = content
      .filter((c) => c.type === 'text' && typeof c.text === 'string')
      .map((c) => c.text as string);
    if (texts.length) chunks.unshift(texts.join('\n'));
  }
  return chunks.join('\n\n').trim();
}

export function AiEngineView() {
  const [model, setModel] = useState(MODELS[0].id);
  const [serverKeyConfigured, setServerKeyConfigured] = useState(false);
  const [sessionKey, setSessionKey] = useState('');
  const [selectedCtx, setSelectedCtx] = useState<Record<string, boolean>>({
    siem: true,
    killchain: true,
    pcap: false,
    ghidra: false,
  });
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [messages, setMessages] = useState<ChatMsg[]>([
    {
      role: 'assistant',
      source: 'Sentinel AI · Ready',
      text: 'I am **Sentinel AI** — your defensive SOC, DFIR, and Threat-Hunting engine inside BlueTeam Workbench.\n\nSelect telemetry context chips below, launch any **Playbook Action**, or ask me to correlate IOCs, write Sigma/YARA rules, inspect decompiled logic, or prioritize security gaps. Runs with your own free **Gemini 3.5 (`gemini-3.5-flash-lite`)** API key (via backend `GEMINI_API_KEY` or session-only memory) — or instant **Offline Analyst Engine** mode with zero keys.',
    },
  ]);

  useEffect(() => {
    fetch('/api/ai/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.configured) setServerKeyConfigured(true);
      })
      .catch(() => {});
  }, []);

  const buildContext = () =>
    (Object.keys(CONTEXT_BUNDLES) as Array<keyof typeof CONTEXT_BUNDLES>)
      .filter((k) => selectedCtx[k])
      .map((k) => `--- ${CONTEXT_BUNDLES[k].label} ---\n${CONTEXT_BUNDLES[k].build()}`)
      .join('\n\n');

  const sendPrompt = async (promptRaw: string) => {
    const prompt = promptRaw.trim();
    if (!prompt || busy) return;
    setError('');
    setInput('');
    setMessages((prev) => [...prev, { role: 'user', source: 'Analyst', text: prompt }]);
    setBusy(true);

    const context = buildContext();
    try {
      // 1) Prefer backend proxy if GEMINI_API_KEY env var is configured on server.py
      if (serverKeyConfigured) {
        const res = await fetch('/api/ai', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ model, prompt, context }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          throw new Error(data.error || `Backend HTTP ${res.status}`);
        }
        setMessages((prev) => [...prev, { role: 'assistant', source: `Live · ${data.model}`, text: data.text }]);
        return;
      }

      // 2) Otherwise, if user entered a session-only API key, call Gemini v1/interactions directly
      const key = sessionKey.trim();
      if (key) {
        const combined = context
          ? `=== WORKBENCH TELEMETRY CONTEXT ===\n${context.slice(0, 18000)}\n\n=== ANALYST REQUEST ===\n${prompt}`
          : prompt;
        const res = await fetch('https://generativelanguage.googleapis.com/v1/interactions', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-goog-api-key': key,
          },
          body: JSON.stringify({
            model,
            system_instruction: DEFENSIVE_SYSTEM_PROMPT,
            input: combined,
            store: false,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          const msg = data?.error?.message || `Gemini API HTTP ${res.status}`;
          throw new Error(msg);
        }
        const text = extractRestText(data) || '(No text returned by model)';
        setMessages((prev) => [...prev, { role: 'assistant', source: `Live · ${model}`, text }]);
        return;
      }

      // 3) Offline deterministic defensive engine fallback
      const fallback = offlineAnalystReply(prompt);
      setMessages((prev) => [...prev, { role: 'assistant', source: 'Offline Analyst Engine', text: fallback }]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Request failed';
      setError(msg);
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          source: 'Offline Fallback',
          text: `Live API call could not complete (${msg}). Falling back to offline analysis:\n\n${offlineAnalystReply(prompt)}`,
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  const liveMode = serverKeyConfigured || Boolean(sessionKey.trim());

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Sparkles size={21} className="text-cyan" />
            Sentinel AI — Defensive Threat-Hunting Engine
          </h1>
          <p className="view-subtitle">
            Powered by your Gemini API key (`gemini-3.5-flash-lite` default, `store: false`) with instant offline playbook fallback.
          </p>
        </div>
        <span className={`badge ${liveMode ? 'badge-ok' : 'badge-amber'}`}>
          <Cpu size={12} /> {liveMode ? `LIVE: ${model}` : 'OFFLINE ENGINE (No Key Set)'}
        </span>
      </div>

      <div className="alert-banner info">
        <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>
          <strong>Authorized Defensive Guardrails Enabled:</strong> Sentinel AI thinks relentlessly through logs, obfuscation,
          Sigma/YARA rules, attack paths, and gap remediation — while refusing malware creation, exploit weaponization,
          or unauthorized attack automation.
        </span>
      </div>

      <div className="card col" style={{ gap: 10 }}>
        <div className="grid-2">
          <div className="col" style={{ gap: 4 }}>
            <label className="mono text-muted" style={{ fontSize: 11 }}>MODEL</label>
            <select
              id="ai-model-select"
              className="select mono"
              value={model}
              onChange={(e) => setModel(e.target.value)}
            >
              {MODELS.map((m) => (
                <option key={m.id} value={m.id}>{m.label}</option>
              ))}
            </select>
          </div>
          <div className="col" style={{ gap: 4 }}>
            <label className="mono text-muted" style={{ fontSize: 11 }}>
              <KeyRound size={11} style={{ display: 'inline', marginRight: 4, verticalAlign: '-1px' }} />
              {serverKeyConfigured ? 'BACKEND ENV KEY ACTIVE (GEMINI_API_KEY)' : 'OPTIONAL SESSION-ONLY GEMINI API KEY (RAM ONLY)'}
            </label>
            <input
              id="ai-key-input"
              type="password"
              className="input mono"
              disabled={serverKeyConfigured}
              value={serverKeyConfigured ? '••••••••••••••••••••••••' : sessionKey}
              onChange={(e) => setSessionKey(e.target.value)}
              placeholder={serverKeyConfigured ? 'Using server env key' : 'Leave blank for Offline Engine or enter session key'}
              autoComplete="off"
            />
          </div>
        </div>

        <div className="flex-between">
          <div className="toolbar">
            <span className="mono text-muted" style={{ fontSize: 11 }}>CONTEXT:</span>
            {(Object.keys(CONTEXT_BUNDLES) as Array<keyof typeof CONTEXT_BUNDLES>).map((key) => {
              const on = Boolean(selectedCtx[key]);
              return (
                <button
                  key={key}
                  className={`btn btn-sm ${on ? 'btn-cyan' : ''}`}
                  onClick={() => setSelectedCtx((p) => ({ ...p, [key]: !p[key] }))}
                >
                  {on ? '✓ ' : '+ '}{CONTEXT_BUNDLES[key].label}
                </button>
              );
            })}
          </div>
          <button
            className="btn btn-sm"
            onClick={() => setMessages((m) => m.slice(0, 1))}
          >
            <Trash2 size={12} /> Clear Chat
          </button>
        </div>

        <div className="toolbar">
          {PLAYBOOKS.map((pb) => (
            <button
              key={pb.id}
              id={`ai-pb-${pb.id}`}
              className="btn btn-emerald btn-sm"
              disabled={busy}
              onClick={() => sendPrompt(pb.prompt)}
            >
              <Sparkles size={12} /> {pb.title}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="alert-banner warn">
          <AlertTriangle size={15} style={{ flexShrink: 0 }} />
          <span>{error}</span>
        </div>
      )}

      <div className="card col" style={{ gap: 10, minHeight: 320, maxHeight: 500, overflowY: 'auto' }}>
        {messages.map((m, idx) => (
          <div
            key={idx}
            style={{
              padding: '10px 12px',
              borderRadius: 10,
              border: `1px solid ${m.role === 'user' ? 'var(--cyan-border)' : 'var(--border-default)'}`,
              background: m.role === 'user' ? 'rgba(0,229,255,0.06)' : '#05080c',
              alignSelf: m.role === 'user' ? 'flex-end' : 'stretch',
              maxWidth: m.role === 'user' ? '85%' : '100%',
            }}
          >
            <div className="flex-between" style={{ marginBottom: 4 }}>
              <span className={`badge ${m.role === 'user' ? 'badge-cyan' : 'badge-ok'}`} style={{ fontSize: 10 }}>
                {m.source}
              </span>
              {m.role === 'assistant' && (
                <button
                  className="btn btn-sm"
                  style={{ padding: '1px 6px', fontSize: 10.5 }}
                  onClick={() => {
                    navigator.clipboard?.writeText(m.text).catch(() => {});
                    setCopiedIdx(idx);
                    setTimeout(() => setCopiedIdx(null), 1500);
                  }}
                >
                  {copiedIdx === idx ? <Check size={11} /> : <Copy size={11} />}
                </button>
              )}
            </div>
            <pre
              style={{
                margin: 0,
                fontFamily: 'inherit',
                fontSize: 12.5,
                lineHeight: 1.55,
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                color: 'var(--text-primary)',
              }}
            >
              {m.text}
            </pre>
          </div>
        ))}
        {busy && (
          <div className="mono text-cyan" style={{ fontSize: 12 }}>
            Analyzing telemetry with {liveMode ? model : 'Offline Analyst Engine'}...
          </div>
        )}
      </div>

      <form
        className="card flex-row"
        style={{ padding: 10, gap: 8, flexWrap: 'nowrap' }}
        onSubmit={(e) => {
          e.preventDefault();
          sendPrompt(input);
        }}
      >
        <input
          id="ai-prompt-input"
          className="input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask Sentinel AI to correlate logs, write Sigma/YARA rules, explain obfuscation, or audit gaps..."
          disabled={busy}
        />
        <button id="ai-send-btn" className="btn btn-cyan" type="submit" disabled={busy || !input.trim()}>
          <Send size={14} /> Run
        </button>
      </form>
    </div>
  );
}
