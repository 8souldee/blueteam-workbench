import { useMemo, useState } from 'react';
import { FileCode2, Copy, Check, Pin, Play } from 'lucide-react';
import {
  parseSigmaSubset,
  runSigmaRule,
  SAMPLE_SIGMA_RULES,
  toElasticKql,
  toSentinelKql,
  toSplunkSpl,
} from '../../utils/sigmaEngine';
import type { RawEvent } from '../../engine/types';
import { Badge, Button, Notice, Panel, SegmentedControl, Textarea } from '../ui';

interface DetectionStudioViewProps {
  events: RawEvent[];
  scenarioTitle: string;
  onPinEvidence: (label: string, kind: string, value: string, mitre?: string) => void;
  onInspectEventId: (id: string) => void;
}

export function DetectionStudioView({
  events,
  scenarioTitle,
  onPinEvidence,
  onInspectEventId,
}: DetectionStudioViewProps) {
  const [yaml, setYaml] = useState(SAMPLE_SIGMA_RULES[0].yaml);
  const [exportFmt, setExportFmt] = useState<'spl' | 'elastic' | 'kql'>('spl');
  const [copied, setCopied] = useState(false);

  const parsed = useMemo(() => parseSigmaSubset(yaml), [yaml]);
  const matches = useMemo(() => runSigmaRule(parsed, events), [parsed, events]);

  const exportedQuery = useMemo(() => {
    if (exportFmt === 'elastic') return toElasticKql(parsed);
    if (exportFmt === 'kql') return toSentinelKql(parsed);
    return toSplunkSpl(parsed);
  }, [exportFmt, parsed]);

  const mitre = parsed.tags.find((t) => /t\d{4}/i.test(t))?.replace(/^attack\./i, '').toUpperCase();

  const copy = () => {
    navigator.clipboard?.writeText(exportedQuery).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div className="br-page">
      <header className="br-head">
        <div>
          <div className="br-head-meta">
            <Badge tone="defender"><FileCode2 size={12} aria-hidden="true" /> Detection Studio</Badge>
            <Badge tone="neutral">Sigma Subset</Badge>
            <Badge tone="neutral">Simulated</Badge>
          </div>
          <h1 className="v2-h1 v2-vt-active-title">Live Sigma Studio &amp; SIEM Exporter</h1>
          <p className="v2-prose" style={{ margin: '6px 0 0', fontSize: 'var(--v2-text-sm)' }}>
            Edit a documented Sigma subset (<code>contains</code>, <code>startswith</code>, <code>endswith</code>, <code>equals</code>, list OR), evaluate live against <strong>{scenarioTitle}</strong>, and export directly to Splunk SPL, Elastic, or Microsoft Sentinel KQL.
          </p>
        </div>

        <Button
          variant="defender"
          onClick={() => onPinEvidence(`Sigma: ${parsed.title}`, 'detection', exportedQuery.slice(0, 140), mitre)}
        >
          <Pin size={14} aria-hidden="true" />
          <span>Pin rule to case</span>
        </Button>
      </header>

      <div className="br-btn-group">
        {SAMPLE_SIGMA_RULES.map((s) => (
          <Button key={s.name} onClick={() => setYaml(s.yaml)}>
            <Play size={13} aria-hidden="true" />
            <span>Load: {s.name}</span>
          </Button>
        ))}
      </div>

      <div className="br-split">
        <Panel>
          <div className="ui-panel-head" style={{ marginBottom: 8 }}>
            <h2 className="v2-h3">Sigma YAML</h2>
            <Badge tone={parsed.errors.length ? 'attacker' : 'ok'}>
              {parsed.errors.length ? 'Syntax issue' : `${parsed.clauses.length} clause(s) · ${matches.length} hit(s)`}
            </Badge>
          </div>
          <Textarea
            rows={14}
            value={yaml}
            onChange={(e) => setYaml(e.target.value)}
            aria-label="Sigma YAML rule editor"
          />
          {parsed.errors.length > 0 && (
            <div style={{ marginTop: 8 }}>
              <Notice tone="warn" title="Parser note">{parsed.errors[0]}</Notice>
            </div>
          )}
        </Panel>

        <div className="br-list">
          <Panel>
            <div className="ui-panel-head" style={{ marginBottom: 8 }}>
              <SegmentedControl<'spl' | 'elastic' | 'kql'>
                label="Export query format"
                value={exportFmt}
                onChange={setExportFmt}
                options={[
                  { value: 'spl', label: 'Splunk SPL' },
                  { value: 'elastic', label: 'Elastic' },
                  { value: 'kql', label: 'Sentinel KQL' },
                ]}
              />
              <Button onClick={copy}>
                {copied ? <Check size={14} /> : <Copy size={14} />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </Button>
            </div>
            <pre className="v2-raw-box">{exportedQuery}</pre>
          </Panel>

          <Panel>
            <h2 className="v2-h3" style={{ marginBottom: 8 }}>
              Live matches ({matches.length}/{events.length} events)
            </h2>
            {matches.length === 0 ? (
              <div className="v2-label">No events matched this rule in the active scenario.</div>
            ) : (
              <div className="br-stream">
                {matches.map((ev) => (
                  <button
                    key={ev.id}
                    type="button"
                    className="br-stream-row"
                    onClick={() => onInspectEventId(ev.id)}
                  >
                    <span className="v2-mono" style={{ fontSize: 12 }}>{ev.id}</span>
                    <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-muted)' }}>{ev.host}</span>
                    <Badge tone={ev.severity === 'CRITICAL' ? 'attacker' : 'warn'}>{ev.severity}</Badge>
                    <span style={{ fontSize: 13 }}>{ev.summary}</span>
                  </button>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
