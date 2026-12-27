import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Play,
  Pause,
  StepForward,
  RotateCcw,
  Eye,
  EyeOff,
  Check,
  X,
  Undo2,
  Sparkles,
  Upload,
  Plus,
  Trash2,
  FlaskConical,
  ShieldCheck,
  AlertTriangle,
  Clock,
} from 'lucide-react';
import { SIEM_LOGS } from '../../data/incidentData';
import {
  ACTION_LABELS,
  BLIND_SPOT_SWITCHES,
  DEFAULT_BRAIN_RULES,
  DEFAULT_SWITCH_STATE,
} from '../../engine/defaults';
import { parseCustomLogText } from '../../engine/pipeline';
import { useBrainWorker } from '../../engine/useBrainWorker';
import type {
  AuditEntry,
  BrainRule,
  ContainmentActionType,
  DecisionStatus,
  RawEvent,
  RuleField,
  RuleOperator,
} from '../../engine/types';
import { useAnimatedNumber } from '../../utils/motion';
import { Badge, Button, EmptyState, Input, Notice, Panel, Select, SegmentedControl, Textarea } from '../ui';
import { IncidentRibbon, type RibbonEvent } from '../ui/IncidentRibbon';

type BrainTab = 'queue' | 'stream' | 'rules' | 'triage' | 'audit';

interface BrainViewV2Props {
  onSendToAi: (prompt: string) => void;
  onInspectEventId?: (eventId: string) => void;
}

const SPEEDS = [0.5, 1, 2, 4, 8];

export function BrainViewV2({ onSendToAi, onInspectEventId }: BrainViewV2Props) {
  const [tab, setTab] = useState<BrainTab>('queue');
  const [customEvents, setCustomEvents] = useState<RawEvent[]>([]);
  const [customText, setCustomText] = useState('');
  const [switches, setSwitches] = useState<Record<string, boolean>>(DEFAULT_SWITCH_STATE);
  const [rules, setRules] = useState<BrainRule[]>(DEFAULT_BRAIN_RULES);
  const [decisionStates, setDecisionStates] = useState<Record<string, DecisionStatus>>({});
  const [audit, setAudit] = useState<AuditEntry[]>([
    {
      id: 'aud-init',
      ts: '08:10:00Z',
      actor: 'engine',
      action: 'Engine initialized',
      target: 'INC-2026-0419',
      outcome: 'info',
      note: 'Deterministic pipeline loaded. All containment actions require human approval.',
    },
  ]);

  const allEvents = useMemo<RawEvent[]>(
    () => [...SIEM_LOGS, ...customEvents].sort((a, b) => a.ts.localeCompare(b.ts)),
    [customEvents]
  );

  const [cursor, setCursor] = useState(SIEM_LOGS.length - 1);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const fileRef = useRef<HTMLInputElement>(null);

  const clampedCursor = Math.max(0, Math.min(allEvents.length - 1, cursor));

  const runOpts = useMemo(
    () => ({ cursor: clampedCursor, switches, rules, decisionStates }),
    [clampedCursor, switches, rules, decisionStates]
  );

  const { snapshot, ruleResults, testRule, workerMode } = useBrainWorker(allEvents, runOpts);
  const animatedRate = useAnimatedNumber(snapshot.detectionRate, 280);

  // Replay timer scaled by speed (0.5x to 8x)
  useEffect(() => {
    if (!playing) return;
    const intervalMs = Math.max(85, Math.round(700 / speed));
    const t = window.setInterval(() => {
      setCursor((c) => {
        if (c >= allEvents.length - 1) {
          setPlaying(false);
          return c;
        }
        return c + 1;
      });
    }, intervalMs);
    return () => window.clearInterval(t);
  }, [playing, speed, allEvents.length]);

  const ribbonEvents = useMemo<RibbonEvent[]>(() => {
    const visibleMap = new Map(snapshot.visibleEvents.map((e) => [e.id, e]));
    return allEvents.map((ev, idx) => {
      const seen = visibleMap.has(ev.id);
      const isFuture = idx > clampedCursor;
      return {
        id: ev.id,
        ts: ev.ts,
        severity: isFuture ? 'INFO' : ev.severity,
        summary: ev.summary,
        blind: !isFuture && !seen,
        contained: false,
      };
    });
  }, [allEvents, clampedCursor, snapshot.visibleEvents]);

  const addAudit = (entry: Omit<AuditEntry, 'id' | 'ts'>) => {
    setAudit((prev) => [
      {
        ...entry,
        id: `aud-${Date.now()}-${prev.length}`,
        ts: new Date().toISOString().slice(11, 19) + 'Z',
      },
      ...prev,
    ]);
  };

  const setDecisionStatus = (id: string, next: DecisionStatus, label: string, target: string) => {
    setDecisionStates((prev) => ({ ...prev, [id]: next }));
    addAudit({
      actor: 'analyst',
      action: next === 'reverted' ? `Undid ${label}` : `${next === 'approved' ? 'Approved' : 'Rejected'} ${label}`,
      target,
      outcome: next === 'pending' ? 'reverted' : next,
      note:
        next === 'approved'
          ? 'Simulated containment recorded (no host/network changes executed).'
          : next === 'rejected'
            ? 'Proposal declined by analyst.'
            : 'Restored to pending review queue.',
    });
  };

  const handleToggleSwitch = (id: string) => {
    setSwitches((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleAddRule = () => {
    const nextId = `rule-custom-${Date.now().toString().slice(-4)}`;
    setRules((prev) => [
      {
        id: nextId,
        name: 'Custom keyword rule',
        enabled: true,
        field: 'combined',
        operator: 'contains',
        pattern: 'update_helper.dll',
        severity: 'HIGH',
        scoreDelta: 22,
        mitre: 'T1036',
        actionType: 'isolate_host',
        actionTargetHint: 'FIN-WKS-042',
        rationale: 'Custom analyst-defined rule.',
      },
      ...prev,
    ]);
  };

  const handleUpdateRule = (id: string, patch: Partial<BrainRule>) => {
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const handleTestRule = (rule: BrainRule) => {
    testRule(rule);
    addAudit({
      actor: 'analyst',
      action: 'Tested rule',
      target: rule.name,
      outcome: 'rule_test',
      note: `Evaluated "${rule.pattern}" against ${allEvents.length} events.`,
    });
  };

  const handleIngestCustom = (raw: string) => {
    const parsed = parseCustomLogText(raw, customEvents.length + 1);
    if (parsed.length === 0) return;
    setCustomEvents((prev) => [...prev, ...parsed]);
    setCursor(allEvents.length + parsed.length - 1);
    addAudit({
      actor: 'analyst',
      action: 'Ingested custom logs',
      target: `${parsed.length} event(s)`,
      outcome: 'info',
      note: 'Normalized client-side into ECS-lite pipeline (local RAM only).',
    });
    setCustomText('');
  };

  const handleUpload = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    handleIngestCustom(text.slice(0, 60000));
  };

  const pipelineStages = [
    { key: 'ingest', label: 'Ingest', count: snapshot.pipelineCounts.ingest },
    { key: 'normalize', label: 'Visible', count: snapshot.pipelineCounts.normalize },
    { key: 'correlate', label: 'Stories', count: snapshot.pipelineCounts.correlate },
    { key: 'score', label: 'High Risk', count: snapshot.pipelineCounts.score },
    { key: 'decide', label: 'Decide', count: snapshot.pipelineCounts.decide },
    { key: 'pending', label: 'Pending', count: snapshot.pipelineCounts.pending, attn: snapshot.pipelineCounts.pending > 0 },
    { key: 'acted', label: 'Approved', count: snapshot.pipelineCounts.acted },
    { key: 'reported', label: 'Report', count: snapshot.pipelineCounts.reported },
  ];

  const activeSwitchCount = BLIND_SPOT_SWITCHES.filter((s) => switches[s.id]).length;
  const activeRuleCount = rules.filter((r) => r.enabled).length;

  return (
    <div className="br-page">
      {/* Header */}
      <header className="br-head">
        <div>
          <div className="br-head-meta">
            <Badge tone="defender">Live Brain Engine</Badge>
            <Badge tone="neutral">{workerMode === 'worker' ? 'Web Worker (inlined)' : 'Main thread fallback'}</Badge>
            <Badge tone="neutral">Simulated</Badge>
          </div>
          <h1 className="v2-h1 v2-vt-active-title">Deterministic Automation Brain</h1>
          <p className="v2-prose" style={{ margin: '6px 0 0', fontSize: 'var(--v2-text-sm)' }}>
            Pure TypeScript pipeline ingesting, normalizing, correlating, scoring, and proposing human-approved containment. Detection rate is computed live from your active sensor switches and rules.
          </p>
        </div>

        <Button
          variant="defender"
          onClick={() =>
            onSendToAi(`Summarize this Brain engine state and recommend the top 3 defensive priorities:\n\n${snapshot.reportSummary}`)
          }
        >
          <Sparkles size={15} aria-hidden="true" />
          <span>Brief Sentinel AI</span>
        </Button>
      </header>

      {/* Computed Metrics */}
      <section className="br-metrics" aria-label="Engine metrics">
        <div className="br-metric">
          <span className="v2-label">Detection rate (computed)</span>
          <span
            className="br-metric-val"
            style={{
              color:
                snapshot.detectionRate >= 80
                  ? 'var(--v2-ok)'
                  : snapshot.detectionRate >= 45
                    ? 'var(--v2-warn)'
                    : 'var(--v2-attacker)',
            }}
          >
            {animatedRate}%
          </span>
          <span className="v2-label">{snapshot.caughtThreats}/{snapshot.totalThreats} High/Crit caught</span>
        </div>

        <div className="br-metric">
          <span className="v2-label">Needs your decision</span>
          <span className="br-metric-val" style={{ color: snapshot.pipelineCounts.pending > 0 ? 'var(--v2-warn)' : 'var(--v2-text-primary)' }}>
            {snapshot.pipelineCounts.pending}
          </span>
          <span className="v2-label">{snapshot.pipelineCounts.acted} approved · human-gated</span>
        </div>

        <div className="br-metric">
          <span className="v2-label">Active blind-spot switches</span>
          <span className="br-metric-val">{activeSwitchCount}/{BLIND_SPOT_SWITCHES.length}</span>
          <span className="v2-label">{snapshot.hiddenEvents.length} events hidden</span>
        </div>

        <div className="br-metric">
          <span className="v2-label">Replay frame</span>
          <span className="br-metric-val">{clampedCursor + 1}/{allEvents.length}</span>
          <span className="v2-label">{activeRuleCount} active rules</span>
        </div>
      </section>

      {/* Pipeline Stages */}
      <Panel>
        <div className="ui-panel-head" style={{ marginBottom: 10 }}>
          <h2 className="v2-h3">Pipeline stages (live counts)</h2>
          <span className="v2-label">Deterministic · zero LLM auto-execution</span>
        </div>
        <div className="br-pipeline" role="list" aria-label="Automation pipeline stages">
          {pipelineStages.map((st) => (
            <div
              key={st.key}
              role="listitem"
              className={`br-stage ${st.attn ? 'is-attention' : st.count > 0 ? 'is-active' : ''}`.trim()}
            >
              <span className="br-stage-label">{st.label}</span>
              <span className="br-stage-count">{st.count}</span>
            </div>
          ))}
        </div>
      </Panel>

      {/* Replay Controls & Ribbon */}
      <Panel>
        <div className="br-controls" style={{ marginBottom: 12 }}>
          <div className="br-btn-group">
            <Button
              id="btn-brain-play"
              variant={playing ? 'default' : 'primary'}
              onClick={() => {
                if (clampedCursor >= allEvents.length - 1) setCursor(0);
                setPlaying((p) => !p);
              }}
            >
              {playing ? <Pause size={15} aria-hidden="true" /> : <Play size={15} aria-hidden="true" />}
              <span>{playing ? 'Pause' : 'Run'}</span>
            </Button>

            <Button
              onClick={() => {
                setPlaying(false);
                setCursor((c) => Math.min(allEvents.length - 1, c + 1));
              }}
              aria-label="Step one event forward"
            >
              <StepForward size={15} aria-hidden="true" />
              <span>Step</span>
            </Button>

            <Button
              onClick={() => {
                setPlaying(false);
                setCursor(0);
              }}
            >
              <RotateCcw size={15} aria-hidden="true" />
              <span>Reset</span>
            </Button>
          </div>

          <div className="br-btn-group">
            <span className="v2-label">Speed:</span>
            <Select
              aria-label="Replay speed"
              value={String(speed)}
              onChange={(e) => setSpeed(Number(e.target.value))}
              style={{ width: 92 }}
            >
              {SPEEDS.map((s) => (
                <option key={s} value={s}>{s}x</option>
              ))}
            </Select>
          </div>
        </div>

        <input
          className="br-scrub"
          type="range"
          min={0}
          max={Math.max(0, allEvents.length - 1)}
          value={clampedCursor}
          onChange={(e) => {
            setPlaying(false);
            setCursor(Number(e.target.value));
          }}
          aria-label="Brain replay frame scrubber"
        />

        <div style={{ marginTop: 12 }}>
          <IncidentRibbon
            events={ribbonEvents}
            selectedId={allEvents[clampedCursor]?.id ?? null}
            onSelect={(ev) => {
              const idx = allEvents.findIndex((x) => x.id === ev.id);
              if (idx >= 0) setCursor(idx);
              onInspectEventId?.(ev.id);
            }}
          />
        </div>
      </Panel>

      {/* 6 Blind-Spot Switches */}
      <Panel>
        <div className="ui-panel-head" style={{ marginBottom: 10 }}>
          <div>
            <h2 className="v2-h3">Blind-spot switches (6 sensors)</h2>
            <p className="v2-label" style={{ margin: '2px 0 0' }}>
              Filters what reaches the correlation engine. Turn sensors on to lift blind spots live.
            </p>
          </div>
          <div className="br-btn-group">
            <Button onClick={() => setSwitches(Object.fromEntries(BLIND_SPOT_SWITCHES.map((s) => [s.id, true])))}>
              All on
            </Button>
            <Button onClick={() => setSwitches(Object.fromEntries(BLIND_SPOT_SWITCHES.map((s) => [s.id, false])))}>
              All off
            </Button>
          </div>
        </div>

        <div className="br-switches" role="group" aria-label="Blind-spot switches">
          {BLIND_SPOT_SWITCHES.map((sw) => {
            const on = Boolean(switches[sw.id]);
            return (
              <button
                key={sw.id}
                type="button"
                className="br-switch"
                aria-pressed={on}
                onClick={() => handleToggleSwitch(sw.id)}
              >
                <div style={{ minWidth: 0 }}>
                  <div className="br-switch-title">{sw.label}</div>
                  <div className="br-switch-note">{on ? `${sw.category} telemetry active` : sw.blindNote}</div>
                </div>
                {on ? (
                  <Eye size={16} aria-hidden="true" style={{ color: 'var(--v2-ok)', flexShrink: 0 }} />
                ) : (
                  <EyeOff size={16} aria-hidden="true" style={{ color: 'var(--v2-attacker)', flexShrink: 0 }} />
                )}
              </button>
            );
          })}
        </div>
      </Panel>

      {/* Brain Workspace Tabs */}
      <SegmentedControl<BrainTab>
        label="Brain sections"
        value={tab}
        onChange={setTab}
        options={[
          { value: 'queue', label: `Decisions (${snapshot.decisions.length})` },
          { value: 'stream', label: `Events (${snapshot.windowEvents.length})` },
          { value: 'rules', label: `Rules (${rules.length})` },
          { value: 'triage', label: 'Auto-Triage & Input' },
          { value: 'audit', label: `Audit (${audit.length})` },
        ]}
      />

      {/* ── QUEUE & STORIES ── */}
      {tab === 'queue' && (
        <div className="br-split">
          <div className="br-list">
            <h2 className="v2-h2">Needs your decision</h2>
            {snapshot.decisions.length === 0 ? (
              <EmptyState
                title="No containment proposals yet"
                description="Enable sensor switches above or advance the replay scrubber to surface rule-backed proposals."
              />
            ) : (
              snapshot.decisions.map((dec) => (
                <div
                  key={dec.id}
                  className={`br-decision-card ${dec.status === 'approved' ? 'is-approved' : ''}`.trim()}
                >
                  <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                      <Badge
                        tone={
                          dec.status === 'approved'
                            ? 'ok'
                            : dec.status === 'rejected'
                              ? 'neutral'
                              : dec.severity === 'CRITICAL'
                                ? 'attacker'
                                : 'warn'
                        }
                      >
                        {dec.status === 'pending' ? 'Needs approval' : dec.status}
                      </Badge>
                      <Badge tone="neutral">{dec.mitre}</Badge>
                      <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-secondary)' }}>
                        Risk {dec.riskScore}/100
                      </span>
                    </div>
                  </div>

                  <div>
                    <div style={{ fontSize: 15, fontWeight: 600 }}>
                      {dec.actionLabel}: <code className="ui-evidence">{dec.target}</code>
                    </div>
                    <div className="v2-label" style={{ marginTop: 4 }}>
                      Rule: {dec.ruleName} · Simulated action only
                    </div>
                  </div>

                  {/* Why breakdown */}
                  <div className="br-why-box">
                    <strong style={{ color: 'var(--v2-text-primary)' }}>Why the engine proposed this</strong>
                    <div style={{ color: 'var(--v2-text-secondary)' }}>{dec.rationale}</div>
                    {dec.scoreBreakdown.map((f) => (
                      <div key={f.label} className="br-score-row">
                        <span>{f.label}</span>
                        <span className="v2-mono">+{f.points}</span>
                      </div>
                    ))}
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, paddingTop: 4 }}>
                      <span className="v2-label">Evidence:</span>
                      {dec.evidenceIds.map((eid) => (
                        <button
                          key={eid}
                          type="button"
                          className="ui-evidence"
                          style={{ cursor: 'pointer' }}
                          onClick={() => onInspectEventId?.(eid)}
                        >
                          {eid}
                        </button>
                      ))}
                    </div>
                    <div className="v2-label" style={{ paddingTop: 4 }}>
                      What would change it: {dec.whatWouldChange}
                    </div>
                  </div>

                  <div className="br-btn-group">
                    {dec.status === 'pending' ? (
                      <>
                        <Button
                          variant="ok"
                          onClick={() => setDecisionStatus(dec.id, 'approved', dec.actionLabel, dec.target)}
                        >
                          <Check size={14} aria-hidden="true" />
                          <span>Approve (Sim)</span>
                        </Button>
                        <Button
                          variant="attacker"
                          onClick={() => setDecisionStatus(dec.id, 'rejected', dec.actionLabel, dec.target)}
                        >
                          <X size={14} aria-hidden="true" />
                          <span>Reject</span>
                        </Button>
                      </>
                    ) : (
                      <Button
                        onClick={() => setDecisionStatus(dec.id, 'pending', dec.actionLabel, dec.target)}
                      >
                        <Undo2 size={14} aria-hidden="true" />
                        <span>Undo</span>
                      </Button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="br-list">
            <h2 className="v2-h2">Ranked incident stories</h2>
            {snapshot.stories.length === 0 ? (
              <EmptyState
                title="No correlated stories"
                description="Correlated stories cluster visible events by host, user, PID, IP, domain, and hash."
              />
            ) : (
              snapshot.stories.map((st) => (
                <Panel key={st.id} subtle>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 6 }}>
                    <Badge tone={st.maxSeverity === 'CRITICAL' ? 'attacker' : 'warn'}>
                      Score {st.riskScore}/100
                    </Badge>
                    <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-muted)' }}>
                      {st.eventIds.length} event(s)
                    </span>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 4 }}>{st.title}</div>
                  <div className="v2-label" style={{ marginBottom: 8 }}>{st.summary}</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {st.mitreTechniques.map((m) => (
                      <code key={m} className="ui-evidence">{m}</code>
                    ))}
                  </div>
                </Panel>
              ))
            )}
          </div>
        </div>
      )}

      {/* ── EVENT STREAM ── */}
      {tab === 'stream' && (
        <div className="br-stream">
          {[...snapshot.windowEvents].reverse().map((ev) => (
            <button
              key={ev.id}
              type="button"
              className={`br-stream-row ${!ev.visible ? 'is-blind' : ''}`.trim()}
              onClick={() => onInspectEventId?.(ev.id)}
            >
              <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-muted)' }}>
                {ev.ts.slice(11, 19)}Z
              </span>
              <span className="v2-mono" style={{ fontSize: 12 }}>{ev.id}</span>
              <Badge
                tone={
                  !ev.visible
                    ? 'attacker'
                    : ev.caughtByRuleIds.length > 0
                      ? 'ok'
                      : 'neutral'
                }
              >
                {!ev.visible ? 'Blind spot' : ev.caughtByRuleIds.length > 0 ? 'Caught' : ev.severity}
              </Badge>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 13, fontWeight: 500 }}>{ev.summary}</div>
                <div className="v2-label">
                  {ev.host} · {ev.feed.toUpperCase()}
                  {ev.pid ? ` · PID ${ev.pid}` : ''}
                  {ev.dstIp ? ` · ${ev.dstIp}${ev.dstPort ? `:${ev.dstPort}` : ''}` : ''}
                  {ev.hasBase64 ? ' · Base64 detected' : ''}
                </div>
              </div>
            </button>
          ))}
        </div>
      )}

      {/* ── RULES EDITOR (When / Then) ── */}
      {tab === 'rules' && (
        <div className="br-list">
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <div>
              <h2 className="v2-h2">When / Then rules editor</h2>
              <p className="v2-label" style={{ margin: '2px 0 0' }}>
                Enable, disable, edit, and test rules live against all {allEvents.length} events.
              </p>
            </div>
            <Button variant="primary" onClick={handleAddRule}>
              <Plus size={15} aria-hidden="true" />
              <span>Add rule</span>
            </Button>
          </div>

          {rules.map((rule) => {
            const res = ruleResults[rule.id];
            return (
              <div key={rule.id} className="br-rule-card">
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                    <Button
                      variant={rule.enabled ? 'ok' : 'default'}
                      aria-pressed={rule.enabled}
                      onClick={() => handleUpdateRule(rule.id, { enabled: !rule.enabled })}
                    >
                      {rule.enabled ? 'Enabled' : 'Disabled'}
                    </Button>
                    <Input
                      value={rule.name}
                      onChange={(e) => handleUpdateRule(rule.id, { name: e.target.value })}
                      aria-label="Rule name"
                      style={{ width: 240 }}
                    />
                  </div>
                  <div className="br-btn-group">
                    <Button variant="defender" onClick={() => handleTestRule(rule)}>
                      <FlaskConical size={14} aria-hidden="true" />
                      <span>Test rule</span>
                    </Button>
                    {rule.id.startsWith('rule-custom-') && (
                      <Button
                        iconOnly
                        variant="ghost"
                        aria-label="Delete rule"
                        onClick={() => setRules((prev) => prev.filter((r) => r.id !== rule.id))}
                      >
                        <Trash2 size={15} aria-hidden="true" />
                      </Button>
                    )}
                  </div>
                </div>

                <div className="br-rule-grid">
                  <div className="ui-field">
                    <label className="v2-label">When field</label>
                    <Select
                      value={rule.field}
                      onChange={(e) => handleUpdateRule(rule.id, { field: e.target.value as RuleField })}
                    >
                      <option value="combined">Combined</option>
                      <option value="summary">Summary</option>
                      <option value="raw">Raw log</option>
                      <option value="source">Source</option>
                      <option value="host">Host</option>
                      <option value="feed">Feed</option>
                    </Select>
                  </div>

                  <div className="ui-field">
                    <label className="v2-label">Operator</label>
                    <Select
                      value={rule.operator}
                      onChange={(e) => handleUpdateRule(rule.id, { operator: e.target.value as RuleOperator })}
                    >
                      <option value="regex">Regex (case-insensitive)</option>
                      <option value="contains">Contains</option>
                      <option value="equals">Equals</option>
                    </Select>
                  </div>

                  <div className="ui-field">
                    <label className="v2-label">Then propose action</label>
                    <Select
                      value={rule.actionType}
                      onChange={(e) =>
                        handleUpdateRule(rule.id, { actionType: e.target.value as ContainmentActionType })
                      }
                    >
                      {Object.entries(ACTION_LABELS).map(([k, label]) => (
                        <option key={k} value={k}>{label}</option>
                      ))}
                    </Select>
                  </div>
                </div>

                <div className="ui-field">
                  <label className="v2-label">Pattern</label>
                  <Input
                    className="v2-mono"
                    value={rule.pattern}
                    onChange={(e) => handleUpdateRule(rule.id, { pattern: e.target.value })}
                  />
                </div>

                {res && (
                  <div className="br-rule-metrics">
                    <Badge tone="ok">{res.hits} hits</Badge>
                    <Badge tone={res.misses > 0 ? 'warn' : 'neutral'}>{res.misses} threat misses</Badge>
                    <Badge tone={res.falsePositives > 0 ? 'attacker' : 'neutral'}>
                      {res.falsePositives} false positives
                    </Badge>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* ── AUTO-TRIAGE (4-step) & CUSTOM INPUT ── */}
      {tab === 'triage' && (
        <div className="br-split">
          <Panel>
            <h2 className="v2-h2" style={{ marginBottom: 12 }}>4-step auto-triage</h2>
            <div className="br-list">
              {snapshot.autoTriage.map((step) => (
                <div key={step.step} className="ui-panel-subtle" style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
                  {step.status === 'complete' ? (
                    <ShieldCheck size={17} aria-hidden="true" style={{ color: 'var(--v2-ok)', flexShrink: 0, marginTop: 2 }} />
                  ) : step.status === 'attention' ? (
                    <AlertTriangle size={17} aria-hidden="true" style={{ color: 'var(--v2-warn)', flexShrink: 0, marginTop: 2 }} />
                  ) : (
                    <Clock size={17} aria-hidden="true" style={{ color: 'var(--v2-text-muted)', flexShrink: 0, marginTop: 2 }} />
                  )}
                  <div>
                    <div style={{ fontSize: 13, fontWeight: 600 }}>
                      Step {step.step}: {step.title}
                    </div>
                    <div className="v2-label" style={{ marginTop: 2 }}>{step.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </Panel>

          <Panel>
            <h2 className="v2-h2" style={{ marginBottom: 6 }}>Ingest custom logs (local RAM)</h2>
            <p className="v2-label" style={{ margin: '0 0 10px' }}>
              Paste lines or load a `.log`/`.txt` file to feed directly through the Brain worker. Untrusted text is never executed.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <Textarea
                value={customText}
                onChange={(e) => setCustomText(e.target.value)}
                placeholder="2026-12-26 09:05:11Z WKS-09 ALERT src=10.1.2.3 dst=198.51.100.42 dpt=4443 beacon"
                aria-label="Paste custom logs"
              />
              <div className="br-btn-group">
                <Button variant="primary" onClick={() => handleIngestCustom(customText)} disabled={!customText.trim()}>
                  Run through Brain
                </Button>
                <Button onClick={() => fileRef.current?.click()}>
                  <Upload size={14} aria-hidden="true" />
                  <span>Load file</span>
                </Button>
                <input ref={fileRef} type="file" style={{ display: 'none' }} onChange={(e) => handleUpload(e.target.files?.[0])} />
              </div>
              {customEvents.length > 0 && (
                <Notice tone="ok" title={`${customEvents.length} custom event(s) loaded`}>
                  Now participating in live normalization, correlation, and rule testing.
                </Notice>
              )}
            </div>
          </Panel>
        </div>
      )}

      {/* ── AUDIT LOG ── */}
      {tab === 'audit' && (
        <Panel>
          <h2 className="v2-h2" style={{ marginBottom: 10 }}>Human-in-the-loop audit log</h2>
          <div className="br-stream">
            {audit.map((entry) => (
              <div key={entry.id} className="br-stream-row" style={{ cursor: 'default' }}>
                <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-muted)' }}>
                  {entry.ts}
                </span>
                <span className="v2-mono" style={{ fontSize: 12 }}>{entry.actor}</span>
                <Badge
                  tone={
                    entry.outcome === 'approved'
                      ? 'ok'
                      : entry.outcome === 'rejected'
                        ? 'attacker'
                        : entry.outcome === 'reverted'
                          ? 'warn'
                          : 'neutral'
                  }
                >
                  {entry.outcome}
                </Badge>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 13, fontWeight: 500 }}>
                    {entry.action}: <code className="ui-evidence">{entry.target}</code>
                  </div>
                  <div className="v2-label">{entry.note}</div>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
