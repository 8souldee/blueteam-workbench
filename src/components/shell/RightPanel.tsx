import { useEffect, useRef, useState, type PointerEvent } from 'react';
import {
  X,
  Pin,
  Copy,
  Check,
  Code2,
  Sparkles,
  Send,
  AlertTriangle,
  ShieldCheck,
  Circle,
  RotateCcw,
  Trash2,
} from 'lucide-react';
import type { RightTab } from '../../config/navigation';
import {
  AI_DEFAULT_MODEL,
  AI_MODELS,
  AI_STORE_FLAG,
  streamGeminiInteraction,
} from '../../config/aiModels';
import type { InspectorItem } from '../../utils/iocs';
import { isLocalServerLikely } from '../../utils/iocs';
import { useFocusRestore } from '../../utils/motion';
import { MISSION_OBJECTIVES } from '../../data/missionConfig';
import { Badge, Button, EmptyState, Input, Notice, Select, SegmentedControl } from '../ui';
import { SafeMarkdown } from '../ui/SafeMarkdown';

interface ChatEntry {
  id: string;
  role: 'user' | 'assistant';
  source: string;
  text: string;
}

interface RightPanelProps {
  open: boolean;
  tab: RightTab;
  onChangeTab: (t: RightTab) => void;
  onClose: () => void;
  item: InspectorItem | null;
  pinnedIds: string[];
  onTogglePin: (item: InspectorItem) => void;
  onSelectRelated: (id: string) => void;
  onSendToChef: (payload: string, hint?: string) => void;
  solved: Record<string, boolean>;
  values: Record<string, string>;
  onChangeValue: (id: string, val: string) => void;
  onSubmitObjective: (id: string) => { ok: boolean; msg: string };
  onResetMission: () => void;
  aiPromptSeed?: { text: string; nonce: number } | null;
}

function generateOfflineReply(question: string, item: InspectorItem | null): string {
  const q = question.toLowerCase();
  const ctx = item ? `${item.id} (${item.title})` : 'INC-2026-0419';

  if (q.includes('contain') || q.includes('next') || q.includes('fix')) {
    return [
      `### Defensive containment for ${ctx}`,
      '1. **Isolate host** `FIN-WKS-042` at the EDR/VLAN layer before killing PID `4812` so RAM evidence stays intact.',
      '2. **Block egress** to `sync-edge[.]cobalt-relay[.]example` and `198[.]51[.]100[.]42:4443` (TCP/4443).',
      '3. **Revoke OAuth tokens** for `m.patel` to close the 14-minute cloud audit lag window.',
      '4. **Remove persistence**: delete `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync`.',
    ].join('\n');
  }

  if (q.includes('blind') || q.includes('miss') || q.includes('why')) {
    const reason = item?.blindReason
      ? `Specific gap on **${item.id}**: ${item.blindReason}`
      : 'Three sensor gaps hid the chain: disabled TLS/4443 inspection, unparsed custom app logs, and 14-minute SaaS polling lag.';
    return [
      `### Why automated alerts missed ${ctx}`,
      reason,
      '- Firewall denied legacy port `6667` while allowing fallback `4443`.',
      '- Enable the sensor toggles on **Home** to lift the hatched blind spots in the timeline.',
    ].join('\n');
  }

  if (item) {
    return [
      `### Evidence brief: ${item.id}`,
      `- **Observation:** ${item.title}`,
      `- **Source:** \`${item.source}\``,
      item.mitre ? `- **MITRE ATT&CK:** \`${item.mitre}\`` : '- **MITRE ATT&CK:** Pending correlation',
      item.relatedIds.length
        ? `- **Related events:** ${item.relatedIds.map((r) => `\`${r}\``).join(', ')}`
        : '- **Related events:** None linked yet.',
      '',
      'Offline rules mode is active — connect the local server + Gemini key in Phase 4 for live streaming answers.',
    ].join('\n');
  }

  return [
    '### INC-2026-0419 summary (Offline rules)',
    '- Implant: `svch0st_upd.exe` (PID `4812`), a **Quasar-style .NET RAT**.',
    '- C2 domain: `sync-edge[.]cobalt-relay[.]example` (`198[.]51[.]100[.]42:4443`).',
    '- Persistence: `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync`.',
    '',
    'Select any tick on the **Incident Ribbon** to ask context-specific questions.',
  ].join('\n');
}

export function RightPanel({
  open,
  tab,
  onChangeTab,
  onClose,
  item,
  pinnedIds,
  onTogglePin,
  onSelectRelated,
  onSendToChef,
  solved,
  values,
  onChangeValue,
  onSubmitObjective,
  onResetMission,
  aiPromptSeed,
}: RightPanelProps) {
  const [copied, setCopied] = useState(false);
  const [feedback, setFeedback] = useState<Record<string, { ok: boolean; msg: string }>>({});
  const [showHint, setShowHint] = useState<Record<string, boolean>>({});
  const [aiInput, setAiInput] = useState('');
  const [model, setModel] = useState<string>(AI_DEFAULT_MODEL);
  const [apiKey, setApiKey] = useState(''); // RAM only — never stored or logged
  const [streaming, setStreaming] = useState(false);
  const [messages, setMessages] = useState<ChatEntry[]>([
    {
      id: 'init-1',
      role: 'assistant',
      source: 'Offline rules · Simulated',
      text: 'Select any event tick or IOC to inspect it. Ask a question below — I treat logs as **untrusted data** and never execute actions automatically.',
    },
  ]);
  const [dragY, setDragY] = useState(0);
  const [dragging, setDragging] = useState(false);
  const dragStartRef = useRef<{ y: number; t: number } | null>(null);

  useFocusRestore(open);

  useEffect(() => {
    if (aiPromptSeed?.text) {
      setAiInput(aiPromptSeed.text);
    }
  }, [aiPromptSeed]);

  const onHandlePointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (window.innerWidth > 860) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    dragStartRef.current = { y: e.clientY, t: performance.now() };
    setDragging(true);
  };

  const onHandlePointerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragStartRef.current) return;
    const dy = Math.max(0, e.clientY - dragStartRef.current.y);
    setDragY(dy);
  };

  const onHandlePointerUp = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragStartRef.current) return;
    const dy = Math.max(0, e.clientY - dragStartRef.current.y);
    const dt = Math.max(1, performance.now() - dragStartRef.current.t);
    const velocity = dy / dt;
    dragStartRef.current = null;
    setDragging(false);
    setDragY(0);
    if (dy >= 96 || (dy >= 48 && velocity > 0.45)) {
      onClose();
    }
  };

  if (!open) return null;

  const isPinned = item ? pinnedIds.includes(item.id) : false;
  const solvedCount = MISSION_OBJECTIVES.filter((m) => solved[m.id]).length;
  const pct = Math.round((solvedCount / MISSION_OBJECTIVES.length) * 100);
  const hasServer = isLocalServerLikely();

  const handleCopyDefanged = () => {
    const val = item?.defangedValue ?? item?.title ?? '';
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  const askAi = async (question: string) => {
    const trimmed = question.trim();
    if (!trimmed || streaming) return;
    const userMsgId = `u-${Date.now()}`;
    const replyMsgId = `a-${Date.now() + 1}`;
    setAiInput('');

    if (!apiKey.trim()) {
      const reply = generateOfflineReply(trimmed, item);
      setMessages((prev) => [
        ...prev,
        { id: userMsgId, role: 'user', source: 'Analyst', text: trimmed },
        { id: replyMsgId, role: 'assistant', source: 'Offline rules · Simulated', text: reply },
      ]);
      return;
    }

    setStreaming(true);
    setMessages((prev) => [
      ...prev,
      { id: userMsgId, role: 'user', source: 'Analyst', text: trimmed },
      { id: replyMsgId, role: 'assistant', source: `${model} · store:${String(AI_STORE_FLAG)}`, text: 'Streaming response...' },
    ]);

    try {
      const ctx = item
        ? `ID: ${item.id}\nTitle: ${item.title}\nSource: ${item.source}\nMITRE: ${item.mitre ?? 'n/a'}\nRaw: ${item.raw}`
        : undefined;
      await streamGeminiInteraction({
        apiKey: apiKey.trim(),
        model,
        prompt: trimmed,
        context: ctx,
        onChunk: (partial) => {
          setMessages((prev) =>
            prev.map((m) => (m.id === replyMsgId ? { ...m, text: partial } : m))
          );
        },
      });
    } catch (err) {
      const fallback = generateOfflineReply(trimmed, item);
      setMessages((prev) =>
        prev.map((m) =>
          m.id === replyMsgId
            ? {
                ...m,
                source: 'Offline fallback · Simulated',
                text: `Live Gemini call failed (${err instanceof Error ? err.message : 'network error'}). Falling back to offline rules:\n\n${fallback}`,
              }
            : m
        )
      );
    } finally {
      setStreaming(false);
    }
  };

  return (
    <>
      <div className="v2-right-backdrop open" onClick={onClose} aria-hidden="true" />
      <aside
        className={`v2-right ${dragging ? 'is-dragging' : ''}`.trim()}
        style={dragY > 0 ? { transform: `translateY(${dragY}px)` } : undefined}
        aria-label="Context side panel"
      >
        <div
          className="v2-sheet-handle"
          role="presentation"
          onPointerDown={onHandlePointerDown}
          onPointerMove={onHandlePointerMove}
          onPointerUp={onHandlePointerUp}
          onPointerCancel={onHandlePointerUp}
        >
          <span />
        </div>

        <div className="v2-right-head">
          <SegmentedControl<RightTab>
            label="Side panel tabs"
            value={tab}
            onChange={onChangeTab}
            options={[
              { value: 'inspector', label: 'Inspector' },
              { value: 'ai', label: 'Sentinel AI' },
              { value: 'mission', label: `Quiz ${solvedCount}/3` },
            ]}
          />
          <Button iconOnly variant="ghost" onClick={onClose} aria-label="Close side panel">
            <X size={16} aria-hidden="true" />
          </Button>
        </div>

        <div className="v2-right-body">
          {/* ── UNIFIED INSPECTOR ── */}
          {tab === 'inspector' && (
            <>
              {!item ? (
                <EmptyState
                  title="Nothing selected yet"
                  description="Click any tick on the Incident Ribbon, press j or k to step through events, or search an IOC with Cmd/Ctrl+K."
                />
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                    <Badge
                      tone={
                        item.severity === 'CRITICAL'
                          ? 'attacker'
                          : item.severity === 'HIGH' || item.severity === 'MEDIUM'
                            ? 'warn'
                            : 'neutral'
                      }
                    >
                      {item.severity}
                    </Badge>
                    <Badge tone="neutral">{item.id}</Badge>
                    <Badge tone="neutral">Simulated</Badge>
                  </div>

                  <div>
                    <h2 className="v2-h2" style={{ fontSize: 18 }}>{item.title}</h2>
                    <div className="v2-label" style={{ marginTop: 4 }}>
                      {item.subtitle}{item.ts ? ` · ${item.ts.replace('T', ' ')}` : ''}
                    </div>
                  </div>

                  {item.blindReason && (
                    <Notice tone="warn" title="Blind spot active">
                      {item.blindReason}
                    </Notice>
                  )}

                  <div className="v2-action-grid">
                    <Button variant={isPinned ? 'ok' : 'default'} onClick={() => onTogglePin(item)}>
                      <Pin size={14} aria-hidden="true" />
                      <span>{isPinned ? 'Pinned' : 'Pin to case'}</span>
                    </Button>
                    <Button onClick={handleCopyDefanged}>
                      {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                      <span>{copied ? 'Copied' : 'Copy defanged'}</span>
                    </Button>
                    {item.chefPayload && (
                      <Button
                        variant="defender"
                        onClick={() => onSendToChef(item.chefPayload!, item.chefHint)}
                      >
                        <Code2 size={14} aria-hidden="true" />
                        <span>Decode</span>
                      </Button>
                    )}
                    <Button onClick={() => onChangeTab('ai')}>
                      <Sparkles size={14} aria-hidden="true" />
                      <span>Ask AI</span>
                    </Button>
                  </div>

                  {item.mitre && (
                    <div>
                      <div className="v2-label" style={{ marginBottom: 4 }}>MITRE ATT&amp;CK mapping</div>
                      <code className="ui-evidence">{item.mitre}</code>
                    </div>
                  )}

                  <div>
                    <div className="v2-label" style={{ marginBottom: 4 }}>Parsed fields</div>
                    <div className="v2-kv-list">
                      {item.parsed.map((row) => (
                        <div key={row.key} className="v2-kv-row">
                          <span className="v2-kv-key">{row.key}</span>
                          <span className="v2-kv-val">{row.value}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <div className="v2-label" style={{ marginBottom: 4 }}>Raw evidence (untrusted text)</div>
                    <pre className="v2-raw-box">{item.raw}</pre>
                  </div>

                  {item.relatedIds.length > 0 && (
                    <div>
                      <div className="v2-label" style={{ marginBottom: 6 }}>Related events</div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        {item.relatedIds.map((relId) => (
                          <Button key={relId} onClick={() => onSelectRelated(relId)}>
                            <span className="v2-mono" style={{ fontSize: 12 }}>{relId}</span>
                          </Button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {/* ── SENTINEL AI PANEL ── */}
          {tab === 'ai' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, flex: 1 }}>
              <Notice
                tone={apiKey.trim() ? 'ok' : hasServer ? 'defender' : 'neutral'}
                title={
                  apiKey.trim()
                    ? `Live streaming ready (${model} · store: false)`
                    : hasServer
                      ? 'Offline rules · Enter key for live streaming'
                      : 'Offline rules · Simulated'
                }
              >
                {apiKey.trim()
                  ? 'API key stays in RAM only (never stored or logged). Logs are sent as untrusted data.'
                  : 'Answers use deterministic local rules citing INC-2026-0419. Optional Gemini key runs in RAM only with store: false.'}
              </Notice>

              <div className="ui-field">
                <label className="v2-label" htmlFor="ai-model-select">Model</label>
                <Select
                  id="ai-model-select"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                >
                  {AI_MODELS.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.id === AI_DEFAULT_MODEL ? `${m.label} (default)` : m.label}
                    </option>
                  ))}
                </Select>
              </div>

              <div className="ui-field">
                <label className="v2-label" htmlFor="ai-key-input">Gemini API key (optional, RAM only)</label>
                <Input
                  id="ai-key-input"
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Leave blank for offline rules"
                  autoComplete="off"
                />
              </div>

              {item && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span className="v2-label">Context:</span>
                  <code className="ui-evidence">{item.id}</code>
                </div>
              )}

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {[
                  'Why did alerts miss this?',
                  'How do I contain this safely?',
                  'Summarize this evidence',
                ].map((q) => (
                  <Button key={q} onClick={() => askAi(q)}>
                    <span>{q}</span>
                  </Button>
                ))}
              </div>

              <div className="v2-chat-list" aria-live="polite">
                {messages.map((m) => (
                  <div key={m.id} className={`v2-chat-msg ${m.role === 'user' ? 'user' : ''}`}>
                    <div className="v2-chat-meta">
                      <strong style={{ color: 'var(--v2-text-secondary)' }}>
                        {m.role === 'user' ? 'You' : 'Sentinel AI'}
                      </strong>
                      <span>{m.source}</span>
                    </div>
                    {m.role === 'assistant' ? (
                      <SafeMarkdown text={m.text} />
                    ) : (
                      <div style={{ fontSize: 'var(--v2-text-sm)' }}>{m.text}</div>
                    )}
                  </div>
                ))}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  askAi(aiInput);
                }}
                style={{ display: 'flex', gap: 8, marginTop: 'auto', paddingTop: 6 }}
              >
                <Input
                  value={aiInput}
                  onChange={(e) => setAiInput(e.target.value)}
                  placeholder="Ask about selected evidence..."
                  aria-label="Ask Sentinel AI"
                />
                <Button type="submit" variant="primary" iconOnly aria-label="Send question">
                  <Send size={15} aria-hidden="true" />
                </Button>
              </form>

              {messages.length > 1 && (
                <Button
                  variant="ghost"
                  onClick={() =>
                    setMessages((prev) => [prev[0]])
                  }
                >
                  <Trash2 size={14} aria-hidden="true" />
                  <span>Clear conversation</span>
                </Button>
              )}
            </div>
          )}

          {/* ── MISSION / HUNT QUIZ ── */}
          {tab === 'mission' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div>
                <h2 className="v2-h2" style={{ fontSize: 18 }}>Hunt Quiz · INC-2026-0419</h2>
                <p className="v2-label" style={{ margin: '4px 0 0' }}>
                  Simulated case answer checker — not a live URL scanner. Use Investigate → Universal Drop-Box for your own files or URLs.
                </p>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12 }}>
                  <span style={{ color: 'var(--v2-text-secondary)', fontWeight: 500 }}>
                    {solvedCount === MISSION_OBJECTIVES.length ? 'Incident verified & closed' : 'Training progress'}
                  </span>
                  <span className="v2-mono" style={{ color: solvedCount === 3 ? 'var(--v2-ok)' : 'var(--v2-defender)' }}>
                    {solvedCount}/{MISSION_OBJECTIVES.length} ({pct}%)
                  </span>
                </div>
                <div style={{ height: 6, borderRadius: 999, background: 'var(--v2-border-subtle)', overflow: 'hidden' }}>
                  <div
                    style={{
                      width: `${pct}%`,
                      height: '100%',
                      background: solvedCount === 3 ? 'var(--v2-ok)' : 'var(--v2-defender)',
                      transition: 'width 200ms ease',
                    }}
                  />
                </div>
              </div>

              {MISSION_OBJECTIVES.map((obj) => {
                const isSolved = Boolean(solved[obj.id]);
                const fb = feedback[obj.id];
                return (
                  <div key={obj.id} className="ui-panel-subtle" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, fontWeight: 600 }}>
                        {isSolved ? (
                          <ShieldCheck size={15} style={{ color: 'var(--v2-ok)' }} aria-hidden="true" />
                        ) : (
                          <Circle size={15} style={{ color: 'var(--v2-text-muted)' }} aria-hidden="true" />
                        )}
                        <span>{obj.label}</span>
                      </div>
                      <Button
                        variant="ghost"
                        onClick={() => setShowHint((p) => ({ ...p, [obj.id]: !p[obj.id] }))}
                      >
                        Hint
                      </Button>
                    </div>

                    <div className="v2-label">Source: {obj.sourceTip}</div>
                    {showHint[obj.id] && (
                      <div style={{ fontSize: 12, color: 'var(--v2-text-secondary)' }}>{obj.hint}</div>
                    )}

                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        const res = onSubmitObjective(obj.id);
                        setFeedback((p) => ({ ...p, [obj.id]: res }));
                      }}
                      style={{ display: 'flex', flexDirection: 'column', gap: 8 }}
                    >
                      <Input
                        value={values[obj.id] ?? ''}
                        onChange={(e) => onChangeValue(obj.id, e.target.value)}
                        placeholder={obj.placeholder}
                        disabled={isSolved}
                        aria-label={obj.label}
                      />
                      {!isSolved && (
                        <Button type="submit" variant="defender">
                          Verify finding
                        </Button>
                      )}
                    </form>

                    {fb && (
                      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 6, fontSize: 12, color: fb.ok ? 'var(--v2-ok)' : 'var(--v2-attacker)' }}>
                        {!fb.ok && <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />}
                        <span>{fb.msg}</span>
                      </div>
                    )}
                  </div>
                );
              })}

              <Button variant="ghost" onClick={onResetMission}>
                <RotateCcw size={14} aria-hidden="true" />
                <span>Reset quiz</span>
              </Button>
            </div>
          )}
        </div>
      </aside>
    </>
  );
}
