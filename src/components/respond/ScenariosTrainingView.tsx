import { useRef, useState } from 'react';
import { BookOpen, Upload, ShieldCheck, AlertTriangle } from 'lucide-react';
import { validateScenarioJson, type TrainingScenario } from '../../data/scenarios';
import { Badge, Button, Input, Notice, Panel } from '../ui';

interface ScenariosTrainingViewProps {
  scenarios: TrainingScenario[];
  activeScenarioId: string;
  onSelectScenario: (id: string) => void;
  onImportScenario: (sc: TrainingScenario) => void;
}

export function ScenariosTrainingView({
  scenarios,
  activeScenarioId,
  onSelectScenario,
  onImportScenario,
}: ScenariosTrainingViewProps) {
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [solved, setSolved] = useState<Record<string, boolean>>({});
  const [showHint, setShowHint] = useState<Record<string, boolean>>({});
  const [feedback, setFeedback] = useState<Record<string, string>>({});
  const [importMsg, setImportMsg] = useState<{ ok: boolean; msg: string } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const active = scenarios.find((s) => s.id === activeScenarioId) ?? scenarios[0];
  const totalPts = active.objectives.reduce((s, o) => s + o.points, 0);
  const earnedPts = active.objectives.reduce((s, o) => s + (solved[`${active.id}:${o.id}`] ? o.points : 0), 0);
  const allDone = active.objectives.length > 0 && earnedPts === totalPts;

  const checkObj = (objId: string, pattern: string) => {
    const key = `${active.id}:${objId}`;
    const val = (answers[key] ?? '').trim();
    if (!val) {
      setFeedback((p) => ({ ...p, [key]: 'Enter an answer from the scenario events.' }));
      return;
    }
    const ok = new RegExp(pattern, 'i').test(val);
    if (ok) {
      setSolved((p) => ({ ...p, [key]: true }));
      setFeedback((p) => ({ ...p, [key]: 'Verified.' }));
    } else {
      setFeedback((p) => ({ ...p, [key]: 'Not quite — check the event table below or view Hint.' }));
    }
  };

  const handleImport = async (file: File | undefined) => {
    if (!file) return;
    try {
      const txt = await file.text();
      const sc = validateScenarioJson(txt);
      onImportScenario(sc);
      onSelectScenario(sc.id);
      setImportMsg({ ok: true, msg: `Imported scenario ${sc.id} (${sc.events.length} events).` });
    } catch (e) {
      setImportMsg({ ok: false, msg: e instanceof Error ? e.message : 'Invalid scenario JSON.' });
    }
  };

  return (
    <div className="br-page">
      <header className="br-head">
        <div>
          <div className="br-head-meta">
            <Badge tone="defender"><BookOpen size={12} aria-hidden="true" /> Scenarios &amp; Training</Badge>
            <Badge tone="neutral">Simulated</Badge>
          </div>
          <h1 className="v2-h1 v2-vt-active-title">Scenario Library &amp; Training Mode</h1>
          <p className="v2-prose" style={{ margin: '6px 0 0', fontSize: 'var(--v2-text-sm)' }}>
            Practice across Quasar-style RAT, OAuth token theft, and Ransomware precursor cases — or import your own JSON scenario.
          </p>
        </div>

        <div>
          <Button onClick={() => fileRef.current?.click()}>
            <Upload size={14} aria-hidden="true" />
            <span>Import JSON scenario</span>
          </Button>
          <input ref={fileRef} type="file" accept=".json" style={{ display: 'none' }} onChange={(e) => handleImport(e.target.files?.[0])} />
        </div>
      </header>

      {importMsg && (
        <Notice tone={importMsg.ok ? 'ok' : 'attacker'}>{importMsg.msg}</Notice>
      )}

      <div className="br-switches" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))' }}>
        {scenarios.map((sc) => (
          <button
            key={sc.id}
            type="button"
            className="br-switch"
            aria-pressed={sc.id === active.id}
            onClick={() => onSelectScenario(sc.id)}
          >
            <div>
              <div style={{ display: 'flex', gap: 6, marginBottom: 4, flexWrap: 'wrap' }}>
                <Badge tone="neutral">{sc.id}</Badge>
                <Badge tone={sc.severity === 'CRITICAL' ? 'attacker' : 'warn'}>{sc.category}</Badge>
              </div>
              <div className="br-switch-title">{sc.title}</div>
              <div className="br-switch-note">{sc.summary}</div>
            </div>
          </button>
        ))}
      </div>

      <div className="br-split">
        <Panel>
          <div className="ui-panel-head" style={{ marginBottom: 10 }}>
            <h2 className="v2-h3">Training objectives</h2>
            <Badge tone={allDone ? 'ok' : 'defender'}>Score: {earnedPts}/{totalPts}</Badge>
          </div>
          <div className="br-list">
            {active.objectives.length === 0 && (
              <div className="v2-label">No quiz objectives included in this custom JSON scenario.</div>
            )}
            {active.objectives.map((obj) => {
              const key = `${active.id}:${obj.id}`;
              const isSolved = Boolean(solved[key]);
              return (
                <div key={obj.id} className="ui-panel-subtle" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <strong style={{ fontSize: 13 }}>
                      {isSolved ? '✓ ' : ''}{obj.label} ({obj.points} pts)
                    </strong>
                    <Button variant="ghost" onClick={() => setShowHint((p) => ({ ...p, [key]: !p[key] }))}>Hint</Button>
                  </div>
                  {showHint[key] && <div className="v2-label">{obj.hint}</div>}
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      checkObj(obj.id, obj.answerPattern);
                    }}
                    style={{ display: 'flex', gap: 8 }}
                  >
                    <Input
                      value={answers[key] ?? ''}
                      onChange={(e) => setAnswers((p) => ({ ...p, [key]: e.target.value }))}
                      placeholder="Enter finding..."
                      disabled={isSolved}
                      aria-label={obj.label}
                    />
                    {!isSolved && <Button type="submit" variant="defender">Check</Button>}
                  </form>
                  {feedback[key] && (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: isSolved ? 'var(--v2-ok)' : 'var(--v2-attacker)' }}>
                      {isSolved ? <ShieldCheck size={14} /> : <AlertTriangle size={14} />}
                      <span>{feedback[key]}</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          {allDone && (
            <div style={{ marginTop: 12 }}>
              <Notice tone="ok" title="After-action review">{active.afterActionNotes}</Notice>
            </div>
          )}
        </Panel>

        <Panel>
          <h2 className="v2-h3" style={{ marginBottom: 8 }}>Scenario events ({active.events.length})</h2>
          <div className="br-stream" style={{ maxHeight: 460, overflowY: 'auto' }}>
            {active.events.map((ev) => (
              <div key={ev.id} className="br-stream-row" style={{ cursor: 'default' }}>
                <span className="v2-mono" style={{ fontSize: 12 }}>{ev.id}</span>
                <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-muted)' }}>{ev.host}</span>
                <Badge tone={ev.severity === 'CRITICAL' ? 'attacker' : ev.severity === 'HIGH' ? 'warn' : 'neutral'}>{ev.severity}</Badge>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 13, fontWeight: 500 }}>{ev.summary}</div>
                  <div className="v2-label v2-mono" style={{ wordBreak: 'break-word' }}>{ev.raw}</div>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  );
}
