import { useEffect, useState } from 'react';
import {
  Sparkles,
  Send,
  Copy,
  Check,
  ShieldCheck,
  KeyRound,
  Cpu,
  Trash2,
  AlertTriangle,
  Workflow,
  Globe,
  Brain,
  FileCode2,
} from 'lucide-react';
import { GHIDRA_DECOMPILED, KILL_CHAIN_STAGES, PCAP_PACKETS, SIEM_LOGS } from '../data/incidentData';

export type AiSpecialistMode = 'automation' | 'osint' | 'reasoning' | 'rules';

interface ChatMsg {
  role: 'user' | 'assistant';
  source: string;
  text: string;
}

const SPECIALIST_MODES: Record<
  AiSpecialistMode,
  { label: string; defaultModel: string; desc: string; instruction: string; icon: typeof Sparkles }
> = {
  automation: {
    label: 'Gemini 3.5 Automation',
    defaultModel: 'gemini-3.5-flash-lite',
    desc: 'Fast multi-step SOC triage, task chaining & incident workflows',
    icon: Workflow,
    instruction:
      'You are Sentinel Automation, a fast, precise defensive SOC automation engine inside BlueTeam Workbench. Break requests into crisp actionable steps with owners, commands, and concrete verification checks. Strictly remain legal and defensive; refuse unauthorized attacks, malware creation, or guardrail bypasses.',
  },
  osint: {
    label: 'OSINT Analyst',
    defaultModel: 'gemini-helium',
    desc: 'Passive OSINT synthesis (CT logs, DNS, RDAP, ASN, breach metadata)',
    icon: Globe,
    instruction:
      'You are Sentinel OSINT, a defensive threat-intelligence and passive Attack Surface Management analyst. Synthesize authorized public OSINT signals (DNS, crt.sh CT logs, RDAP, ASN, Shodan/Censys banners, official breach metadata) into risk scores, attribution caveats, and defensive remediation. Refuse illegal dark-web/stolen-dump scraping or unauthorized targeting.',
  },
  reasoning: {
    label: 'Deep Reasoning (Resonance)',
    defaultModel: 'gemini-4-carbon',
    desc: 'Multi-signal root-cause correlation, architecture & threat modeling',
    icon: Brain,
    instruction:
      'You are Sentinel Deep Reasoning (Resonance Mode), a principal security architect and DFIR strategist. Connect subtle signals across network, endpoint, memory, cloud, and supply chain; surface hidden assumptions, blind spots, and highest-leverage architectural fixes with MITRE ATT&CK and CIS/NIST mappings. Strictly defensive and authorized.',
  },
  rules: {
    label: 'Sigma / YARA Engineer',
    defaultModel: 'gemini-3.5-flash-lite',
    desc: 'Draft clean, low-noise Sigma, YARA, Suricata & auditd rules',
    icon: FileCode2,
    instruction:
      'You are Sentinel Detection Engineer. Output clean, syntactically valid Sigma YAML, YARA rules, Suricata rules, or Linux auditd tripwires with false-positive notes and tuning tips. Strictly defensive.',
  },
};

const MODELS = [
  { id: 'gemini-3.5-flash-lite', label: 'gemini-3.5-flash-lite (Fast Automation / Free Tier)' },
  { id: 'gemini-helium', label: 'gemini-helium (General & OSINT)' },
  { id: 'gemini-4-carbon', label: 'gemini-4-carbon (Deep Reasoning / Audit)' },
  { id: 'gemini-4-neon', label: 'gemini-4-neon (Frontier Fast)' },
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

const PLAYBOOKS: Array<{ id: string; title: string; mode: AiSpecialistMode; prompt: string }> = [
  {
    id: 'correlate',
    title: 'Correlate Full Attack Chain',
    mode: 'reasoning',
    prompt: 'Correlate the telemetry into a minute-by-minute root-cause timeline connecting delivery, PID 4812, persistence, C2, and cloud token replay.',
  },
  {
    id: 'osint_brief',
    title: 'OSINT Exposure Brief',
    mode: 'osint',
    prompt: 'Assess the external exposure indicators (sync-edge.cobalt-relay.example, 198.51.100.42:4443, 203.0.113.77:8443) and propose passive OSINT checks and defensive DNS/egress controls.',
  },
  {
    id: 'sigma_yara',
    title: 'Generate Sigma & YARA Rules',
    mode: 'rules',
    prompt: 'Write one production-quality Sigma rule and one YARA rule to detect svch0st_upd.exe, WinTelemetrySync, Global\\QL_RAT_2026_MUTEX, and the XOR 0x5A C2 beacon.',
  },
  {
    id: 'contain',
    title: 'Containment Automation Plan',
    mode: 'automation',
    prompt: 'Give a prioritized P1/P2 automated containment and eradication checklist for FIN-WKS-042, DC-01, and M365, mapped to CIS/NIST controls.',
  },
];

const PIPELINE_STEPS = [
  { label: '1. Correlate Signals', mode: 'reasoning' as AiSpecialistMode, prompt: 'Summarize the top 3 correlated IOC pivots and blind spots in 4 concise bullets.' },
  { label: '2. Passive OSINT Assessment', mode: 'osint' as AiSpecialistMode, prompt: 'Outline passive OSINT checks and risk caveats for the C2 domain and TEST-NET relay IPs.' },
  { label: '3. Draft Detection Rules', mode: 'rules' as AiSpecialistMode, prompt: 'Output a compact YARA rule and Sigma rule covering svch0st_upd.exe and WinTelemetrySync.' },
  { label: '4. Build Containment Brief', mode: 'automation' as AiSpecialistMode, prompt: 'Output an ordered P1 containment checklist for SOC Lead, IAM, and NetOps.' },
];

function offlineAnalystReply(prompt: string, mode: AiSpecialistMode): string {
  const p = prompt.toLowerCase();
  if (mode === 'rules' || p.includes('sigma') || p.includes('yara')) {
    return `[OFFLINE ${mode.toUpperCase()} ENGINE]
\`\`\`yara
rule DarkLedger_QuasarRAT_2026 {
  meta:
    severity = "critical"
  strings:
    $mutex  = "Global\\\\QL_RAT_2026_MUTEX" ascii wide
    $runkey = "WinTelemetrySync" ascii wide
    $xor_c2 = { 29 23 34 39 77 3F 3E 3D 3F 74 39 35 38 3B 36 2E }
  condition:
    uint16(0) == 0x5A4D and (2 of them)
}
\`\`\`
Sigma: Alert on \`Image|endswith: '\\svch0st_upd.exe'\` or \`TargetObject|contains: 'WinTelemetrySync'\`.`;
  }
  if (mode === 'osint' || p.includes('osint')) {
    return `[OFFLINE OSINT ENGINE]
- **Domain:** \`sync-edge.cobalt-relay.example\` (4-day-old dynamic DNS pattern, TTL=30s)
- **Relay IP:** \`198.51.100.42:4443\` (self-signed TLS, legacy port 6667 fallback blocked)
- **Staging IP:** \`203.0.113.77:8443\` (\`/stage.ps1\` fetched with PowerShell UA)
- **Legal Checks:** Run \`backend/osint_passive.py ct\`, \`rdap\`, \`dns\`, and official \`hibp-meta\` (with \`HIBP_API_KEY\`).
- **Defense:** Sinkhole domain, block egress TCP/4443, alert on young TLS certs.`;
  }
  if (mode === 'automation' || p.includes('contain') || p.includes('p1')) {
    return `[OFFLINE AUTOMATION ENGINE]
1. **SOC Lead:** Preserve RAM dump of \`FIN-WKS-042\`, isolate endpoint via EDR.
2. **NetOps:** Sinkhole \`sync-edge.cobalt-relay.example\` & block \`198.51.100.42:4443\` + \`203.0.113.77:8443\`.
3. **IAM/Cloud:** Revoke \`m.patel\` M365 & GitHub tokens; rotate secrets; enable streaming audit webhooks.
4. **Endpoint:** Remove \`HKCU\\...\\Run\\WinTelemetrySync\`, deploy YARA rule, enable PS 4104 logging.`;
  }
  return `[OFFLINE DEEP REASONING / RESONANCE ENGINE]
- **Root-Cause Chain:** Phish LNK → Hidden PowerShell (\`PID 3904\`) → Masqueraded \`svch0st_upd.exe\` (**PID 4812**) → Run-key persistence → Reverse TCP/4443 beacon → LSASS read + 14-min blind-spot OAuth replay → SMB/445 probe on \`DC-01\`.
- **Why Automation Missed It:** Firewall blocked legacy TCP/6667 (false comfort), PS 4104 was off, raw app logs weren't ETL-parsed, and cloud polling lagged 14 min.
- **Highest-Leverage Fixes:** Enable PS 4104 + Egress TCP/4443 proxy + streaming cloud audit webhooks.`;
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

interface AiEngineViewProps {
  incomingPrompt?: { text: string; nonce: number } | null;
}

export function AiEngineView({ incomingPrompt }: AiEngineViewProps) {
  const [mode, setMode] = useState<AiSpecialistMode>('automation');
  const [model, setModel] = useState('gemini-3.5-flash-lite');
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
  const [pipelineStep, setPipelineStep] = useState<number | null>(null);
  const [error, setError] = useState('');
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [messages, setMessages] = useState<ChatMsg[]>([
    {
      role: 'assistant',
      source: 'Sentinel AI Suite · Ready',
      text: 'Choose a specialist mode (**Gemini 3.5 Automation**, **OSINT Analyst**, **Deep Reasoning / Resonance**, or **Sigma/YARA Engineer**), launch a single playbook, or run the **4-Step Auto-Triage Pipeline**.\n\nUses your backend `GEMINI_API_KEY` or optional session-only RAM key (`store: false`) — falls back cleanly to offline engines with zero key.',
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

  useEffect(() => {
    if (incomingPrompt?.text) {
      setInput(incomingPrompt.text);
      setMode('reasoning');
      setModel('gemini-4-carbon');
    }
  }, [incomingPrompt]);

  const buildContext = () =>
    (Object.keys(CONTEXT_BUNDLES) as Array<keyof typeof CONTEXT_BUNDLES>)
      .filter((k) => selectedCtx[k])
      .map((k) => `--- ${CONTEXT_BUNDLES[k].label} ---\n${CONTEXT_BUNDLES[k].build()}`)
      .join('\n\n');

  const callModelOnce = async (
    prompt: string,
    activeMode: AiSpecialistMode,
    activeModel: string
  ): Promise<{ source: string; text: string }> => {
    const context = buildContext();
    const spec = SPECIALIST_MODES[activeMode];

    if (serverKeyConfigured) {
      const res = await fetch('/api/ai', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ model: activeModel, mode: activeMode, prompt, context }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || `Backend HTTP ${res.status}`);
      return { source: `Live · ${spec.label} (${data.model})`, text: data.text };
    }

    const key = sessionKey.trim();
    if (key) {
      const combined = context
        ? `=== WORKBENCH TELEMETRY CONTEXT ===\n${context.slice(0, 18000)}\n\n=== ANALYST REQUEST ===\n${prompt}`
        : prompt;
      const res = await fetch('https://generativelanguage.googleapis.com/v1/interactions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
        body: JSON.stringify({
          model: activeModel,
          system_instruction: spec.instruction,
          input: combined,
          store: false,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error?.message || `Gemini API HTTP ${res.status}`);
      return { source: `Live · ${spec.label} (${activeModel})`, text: extractRestText(data) || '(Empty response)' };
    }

    return { source: `Offline · ${spec.label}`, text: offlineAnalystReply(prompt, activeMode) };
  };

  const sendPrompt = async (promptRaw: string, overrideMode?: AiSpecialistMode) => {
    const prompt = promptRaw.trim();
    if (!prompt || busy) return;
    const useMode = overrideMode ?? mode;
    const useModel = overrideMode ? SPECIALIST_MODES[overrideMode].defaultModel : model;
    setError('');
    setInput('');
    setMessages((prev) => [...prev, { role: 'user', source: `Analyst → ${SPECIALIST_MODES[useMode].label}`, text: prompt }]);
    setBusy(true);
    try {
      const out = await callModelOnce(prompt, useMode, useModel);
      setMessages((prev) => [...prev, { role: 'assistant', ...out }]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Request failed';
      setError(msg);
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', source: 'Offline Fallback', text: `Live API failed (${msg}):\n\n${offlineAnalystReply(prompt, useMode)}` },
      ]);
    } finally {
      setBusy(false);
    }
  };

  const runAutomationPipeline = async () => {
    if (busy) return;
    setBusy(true);
    setError('');
    for (let i = 0; i < PIPELINE_STEPS.length; i++) {
      const st = PIPELINE_STEPS[i];
      setPipelineStep(i);
      setMessages((prev) => [...prev, { role: 'user', source: `Auto-Pipeline · ${st.label}`, text: st.prompt }]);
      try {
        const out = await callModelOnce(st.prompt, st.mode, SPECIALIST_MODES[st.mode].defaultModel);
        setMessages((prev) => [...prev, { role: 'assistant', ...out }]);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Request failed';
        setError(msg);
        setMessages((prev) => [
          ...prev,
          { role: 'assistant', source: `Offline · ${st.label}`, text: offlineAnalystReply(st.prompt, st.mode) },
        ]);
      }
    }
    setPipelineStep(null);
    setBusy(false);
  };

  const liveMode = serverKeyConfigured || Boolean(sessionKey.trim());

  return (
    <div className="view-stack">
      <div className="view-header">
        <div>
          <h1 className="view-title">
            <Sparkles size={21} className="text-cyan" />
            Sentinel AI Suite — Automation, OSINT &amp; Deep Reasoning
          </h1>
          <p className="view-subtitle">
            4 specialized defensive AI modes powered by Gemini 3.5 / Helium / 4-Carbon (`store: false`) with chained multi-step task automation &amp; offline fallback.
          </p>
        </div>
        <div className="flex-row">
          <span className={`badge ${liveMode ? 'badge-ok' : 'badge-amber'}`}>
            <Cpu size={12} /> {liveMode ? `LIVE: ${model}` : 'OFFLINE ENGINE'}
          </span>
          <button
            id="btn-ai-pipeline"
            className="btn btn-emerald btn-sm"
            disabled={busy}
            onClick={runAutomationPipeline}
          >
            <Workflow size={13} />
            {pipelineStep !== null ? `Running Step ${pipelineStep + 1}/4...` : 'Run 4-Step Auto-Triage'}
          </button>
        </div>
      </div>

      {/* Specialist Mode Tabs */}
      <div className="tab-strip">
        {(Object.keys(SPECIALIST_MODES) as AiSpecialistMode[]).map((k) => {
          const spec = SPECIALIST_MODES[k];
          const Icon = spec.icon;
          return (
            <button
              key={k}
              className={`tab-btn ${mode === k ? 'active' : ''}`}
              onClick={() => { setMode(k); setModel(spec.defaultModel); }}
            >
              <Icon size={13} /> {spec.label}
            </button>
          );
        })}
      </div>

      <div className="alert-banner info">
        <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>
          <strong>Active Specialist:</strong> {SPECIALIST_MODES[mode].desc}. Strictly authorized &amp; defensive — refuses malware creation, exploit weaponization, illegal scraping, or guardrail bypasses.
        </span>
      </div>

      <div className="card col" style={{ gap: 10 }}>
        <div className="grid-2">
          <div className="col" style={{ gap: 4 }}>
            <label className="mono text-muted" style={{ fontSize: 11 }}>MODEL</label>
            <select id="ai-model-select" className="select mono" value={model} onChange={(e) => setModel(e.target.value)}>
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
          <button className="btn btn-sm" onClick={() => setMessages((m) => m.slice(0, 1))}>
            <Trash2 size={12} /> Clear Chat
          </button>
        </div>

        <div className="toolbar">
          {PLAYBOOKS.map((pb) => (
            <button
              key={pb.id}
              className="btn btn-sm btn-emerald"
              disabled={busy}
              onClick={() => sendPrompt(pb.prompt, pb.mode)}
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

      <div className="card col" style={{ gap: 10, minHeight: 280, maxHeight: 460, overflowY: 'auto' }}>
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
        {busy && <div className="mono text-cyan" style={{ fontSize: 12 }}>Running {SPECIALIST_MODES[mode].label}...</div>}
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
          placeholder={`Ask ${SPECIALIST_MODES[mode].label}...`}
          disabled={busy}
        />
        <button id="ai-send-btn" className="btn btn-cyan" type="submit" disabled={busy || !input.trim()}>
          <Send size={14} /> Run
        </button>
      </form>
    </div>
  );
}
