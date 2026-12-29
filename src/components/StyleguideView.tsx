import { useMemo, useState } from 'react';
import { Eye, EyeOff, ShieldAlert, ShieldCheck, AlertTriangle, ArrowLeft, Search, Loader2 } from 'lucide-react';
import { SIEM_LOGS } from '../data/incidentData';
import { useTheme } from '../hooks/useTheme';
import { Badge, Button, EmptyState, EvidenceChip, Input, Kbd, Notice, Panel, Select, Textarea, ThemeSwitch } from './ui';
import { IncidentRibbon, type RibbonEvent } from './ui/IncidentRibbon';

const TOKENS: Array<{ name: string; cssVar: string; lightHex: string; darkHex: string; contrast: string }> = [
  { name: 'canvas', cssVar: '--v2-canvas', lightHex: '#F5F7F9', darkHex: '#000000', contrast: 'Surface' },
  { name: 'rail', cssVar: '--v2-rail', lightHex: '#ECEFF3', darkHex: '#05070A', contrast: 'Surface' },
  { name: 'surface', cssVar: '--v2-surface', lightHex: '#FFFFFF', darkHex: '#0A0E14', contrast: 'Surface' },
  { name: 'hover', cssVar: '--v2-hover', lightHex: '#E7ECF2', darkHex: '#161F2D', contrast: 'Surface' },
  { name: 'border-subtle', cssVar: '--v2-border-subtle', lightHex: '#E1E6ED', darkHex: '#182230', contrast: 'Rule' },
  { name: 'border-default', cssVar: '--v2-border-default', lightHex: '#CBD3DE', darkHex: '#253348', contrast: 'Rule' },
  { name: 'border-strong', cssVar: '--v2-border-strong', lightHex: '#7A8699', darkHex: '#56708F', contrast: 'Rule' },
  { name: 'text-primary', cssVar: '--v2-text-primary', lightHex: '#111722', darkHex: '#EAF0F7', contrast: '17.9 / 16.9 AA' },
  { name: 'text-secondary', cssVar: '--v2-text-secondary', lightHex: '#3E4859', darkHex: '#A8BBD0', contrast: '9.2 / 9.8 AA' },
  { name: 'text-muted', cssVar: '--v2-text-muted', lightHex: '#566073', darkHex: '#8497B0', contrast: '6.3 / 6.5 AA' },
  { name: 'defender', cssVar: '--v2-defender', lightHex: '#00647A', darkHex: '#4DD4EC', contrast: '6.8 / 11.0 AA' },
  { name: 'attacker', cssVar: '--v2-attacker', lightHex: '#B4163C', darkHex: '#FF6681', contrast: '6.7 / 6.9 AA' },
  { name: 'ok', cssVar: '--v2-ok', lightHex: '#0A663B', darkHex: '#35D98A', contrast: '7.1 / 10.5 AA' },
  { name: 'warn', cssVar: '--v2-warn', lightHex: '#854D00', darkHex: '#FFB020', contrast: '6.9 / 10.6 AA' },
];

export function StyleguideView({ onExit }: { onExit: () => void }) {
  const { choice, resolved, setChoice } = useTheme();
  const [sensorC2, setSensorC2] = useState(false);
  const [sensorCloud, setSensorCloud] = useState(false);
  const [contained, setContained] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>('NET-105');

  const ribbonEvents = useMemo<RibbonEvent[]>(() => {
    const ordered = [...SIEM_LOGS].sort((a, b) => a.ts.localeCompare(b.ts));
    return ordered.map((l) => {
      const isC2Blind = !sensorC2 && /4443|cobalt-relay|c3luYy1lZGdl|telemetry_shim|net_bridge|cfg_loader/i.test(l.raw);
      const isCloudBlind = !sensorCloud && l.feed === 'cloud';
      return {
        id: l.id,
        ts: l.ts,
        severity: l.severity,
        summary: l.summary,
        blind: isC2Blind || isCloudBlind,
        contained: contained && l.severity === 'CRITICAL',
      };
    });
  }, [sensorC2, sensorCloud, contained]);

  const selected = ribbonEvents.find((e) => e.id === selectedId) ?? null;

  return (
    <div className="v2-scope sg-page">
      <div className="sg-container">
        <header className="sg-header">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Button variant="ghost" onClick={onExit}>
                <ArrowLeft size={16} aria-hidden="true" />
                Back to app
              </Button>
              <Badge tone="defender">Phase 1 · Styleguide</Badge>
            </div>
            <h1 className="v2-h1">The Evidence Ledger</h1>
            <p className="v2-prose" style={{ margin: 0 }}>
              Design system preview for BlueTeam Workbench v2. Calm surfaces, IBM Plex Latin typography
              (woff2-only inlined), semantic color only, and the signature hatched Incident Ribbon.
            </p>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 6 }}>
            <ThemeSwitch value={choice} onChange={setChoice} />
            <span className="v2-label">Active theme: {resolved}</span>
          </div>
        </header>

        {/* 1. Signature Incident Ribbon */}
        <section className="sg-section">
          <div className="ui-panel-head" style={{ marginBottom: 0 }}>
            <div>
              <h2 className="v2-h2">Incident Ribbon (signature element)</h2>
              <p className="v2-secondary" style={{ margin: '4px 0 0', fontSize: 13 }}>
                All 27 events of INC-2026-0419 in time order. Blind spots are hatched — toggle a sensor to lift the hatch.
              </p>
            </div>
            <div className="sg-row">
              <Button variant={sensorC2 ? 'ok' : 'default'} onClick={() => setSensorC2((v) => !v)}>
                {sensorC2 ? <Eye size={14} aria-hidden="true" /> : <EyeOff size={14} aria-hidden="true" />}
                Egress &amp; ETL sensor
              </Button>
              <Button variant={sensorCloud ? 'ok' : 'default'} onClick={() => setSensorCloud((v) => !v)}>
                {sensorCloud ? <Eye size={14} aria-hidden="true" /> : <EyeOff size={14} aria-hidden="true" />}
                Cloud webhook
              </Button>
              <Button variant={contained ? 'ok' : 'default'} onClick={() => setContained((v) => !v)}>
                <ShieldCheck size={14} aria-hidden="true" />
                {contained ? 'Contained' : 'Mark contained'}
              </Button>
            </div>
          </div>

          <Panel>
            <IncidentRibbon events={ribbonEvents} selectedId={selectedId} onSelect={(e) => setSelectedId(e.id)} />
            {selected && (
              <div style={{ marginTop: 16, paddingTop: 14, borderTop: '1px solid var(--v2-border-subtle)', display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                  <EvidenceChip>{selected.id}</EvidenceChip>
                  <span style={{ fontSize: 13, fontWeight: 500 }}>{selected.summary}</span>
                </div>
                <Badge tone={selected.contained ? 'ok' : selected.blind ? 'attacker' : 'defender'}>
                  {selected.contained ? 'Contained' : selected.blind ? 'Blind spot' : 'Visible'}
                </Badge>
              </div>
            )}
          </Panel>

          <Panel subtle>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
              <span className="v2-label">Compact header variant</span>
              <div style={{ flex: '1 1 240px', maxWidth: 420 }}>
                <IncidentRibbon events={ribbonEvents} selectedId={selectedId} compact showLegend={false} onSelect={(e) => setSelectedId(e.id)} />
              </div>
            </div>
          </Panel>
        </section>

        {/* 2. Color Tokens */}
        <section className="sg-section">
          <h2 className="v2-h2">Semantic tokens ({resolved})</h2>
          <div className="sg-swatches">
            {TOKENS.map((tok) => (
              <div key={tok.name} className="sg-swatch">
                <div className="sg-swatch-color" style={{ background: `var(${tok.cssVar})` }} />
                <div className="sg-swatch-meta">
                  <span style={{ fontSize: 12, fontWeight: 600 }}>{tok.name}</span>
                  <span className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-muted)' }}>
                    {resolved === 'light' ? tok.lightHex : tok.darkHex}
                  </span>
                  <span className="v2-label">{tok.contrast}</span>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* 3. Typography */}
        <section className="sg-section">
          <h2 className="v2-h2">Typography (IBM Plex Latin, woff2 only)</h2>
          <Panel style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="v2-serif" style={{ fontSize: 36, fontWeight: 600, lineHeight: 1.15 }}>36px Serif — Case Title</div>
            <div className="v2-serif" style={{ fontSize: 28, fontWeight: 600, lineHeight: 1.2 }}>28px Serif — Operation Quiet Ledger</div>
            <div className="v2-serif" style={{ fontSize: 20, fontWeight: 600, lineHeight: 1.3 }}>20px Serif — Section Heading</div>
            <div style={{ fontSize: 16, fontWeight: 600 }}>16px Sans — Subheading &amp; Card Lead</div>
            <p className="v2-prose" style={{ margin: 0, fontSize: 14 }}>
              14px Sans body — A Quasar-style .NET RAT executed on FIN-WKS-042 while legacy firewall port 6667 gave a false sense of containment. Prose stays capped at 72 characters per line for calm reading on desktop and phone.
            </p>
            <div style={{ fontSize: 13, color: 'var(--v2-text-secondary)' }}>13px Sans — Secondary UI label and table metadata</div>
            <div className="v2-mono" style={{ fontSize: 12, color: 'var(--v2-text-primary)', overflowWrap: 'anywhere' }}>
              12px Mono — sync-edge.cobalt-relay.example · 198.51.100.42:4443 · PID 4812 · 6757fdbf08ab90c25bdbe9b85962138f
            </div>
          </Panel>
        </section>

        {/* 4. Controls & Badges */}
        <section className="sg-section">
          <h2 className="v2-h2">Controls, badges &amp; evidence chips</h2>
          <Panel style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div className="sg-row">
              <Button variant="primary">Continue investigation</Button>
              <Button variant="defender">Decode payload</Button>
              <Button variant="ok">Approve containment</Button>
              <Button variant="attacker">Reject action</Button>
              <Button>Secondary</Button>
              <Button variant="ghost">Ghost</Button>
              <Button disabled>Disabled</Button>
            </div>
            <div className="sg-row">
              <Badge tone="defender" icon={<ShieldCheck size={12} aria-hidden="true" />}>Visible</Badge>
              <Badge tone="attacker" icon={<ShieldAlert size={12} aria-hidden="true" />}>Blind spot</Badge>
              <Badge tone="warn" icon={<AlertTriangle size={12} aria-hidden="true" />}>Needs review</Badge>
              <Badge tone="ok" icon={<ShieldCheck size={12} aria-hidden="true" />}>Contained</Badge>
              <Badge>Simulated</Badge>
              <EvidenceChip>198.51.100.42:4443</EvidenceChip>
              <Kbd>Ctrl</Kbd>
              <Kbd>K</Kbd>
            </div>
            <div className="sg-grid-2">
              <label className="ui-field">
                <span className="v2-label">Search evidence</span>
                <Input placeholder="Filter by PID, IP, domain, or rule…" />
              </label>
              <label className="ui-field">
                <span className="v2-label">Severity filter</span>
                <Select defaultValue="all">
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                </Select>
              </label>
            </div>
            <label className="ui-field">
              <span className="v2-label">Raw artifact input (rendered as plain text only)</span>
              <Textarea defaultValue="src=10.14.22.105 dst=198.51.100.42 dpt=4443 proto=TCP action=ALLOW" />
            </label>
          </Panel>
        </section>

        {/* 5. Feedback States */}
        <section className="sg-section">
          <h2 className="v2-h2">States (empty, loading, error, success)</h2>
          <div className="sg-grid-2">
            <Notice tone="defender" title="Needs local server">
              Live posture scans and SSE streams require running backend/server.py locally. Offline tools keep working.
            </Notice>
            <Notice tone="ok" title="Action approved &amp; logged">
              Simulated isolation queued for FIN-WKS-042. Undo available in the audit log.
            </Notice>
            <Notice tone="warn" title="Partial telemetry">
              Cloud audit logs arrive 14 minutes late in this scenario.
            </Notice>
            <Notice tone="attacker" title="Verification failed">
              Host header rejected to prevent DNS rebinding.
            </Notice>
          </div>
          <div className="sg-grid-2">
            <EmptyState
              icon={<Search size={22} className="v2-muted" aria-hidden="true" />}
              title="No matching events"
              description="Try clearing a sensor toggle or broadening your search keyword."
              action={<Button>Clear filters</Button>}
            />
            <EmptyState
              icon={<Loader2 size={22} className="v2-muted" aria-hidden="true" />}
              title="Loading local analysis…"
              description="Running deterministic pipeline inside a Web Worker so the interface stays responsive."
            />
          </div>
        </section>
      </div>
    </div>
  );
}
