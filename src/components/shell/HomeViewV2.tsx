import { ArrowRight, CheckCircle2, Eye, EyeOff, Compass, Pin, Target } from 'lucide-react';
import { AREAS, type AreaId } from '../../config/navigation';
import { IncidentRibbon, type RibbonEvent } from '../ui/IncidentRibbon';
import { Badge, Button, Panel } from '../ui';
import type { SensorKey, SensorState } from '../../utils/iocs';

interface HomeViewV2Props {
  ribbonEvents: RibbonEvent[];
  selectedEventId: string | null;
  sensors: SensorState;
  solvedCount: number;
  pinnedCount: number;
  incidentResolved: boolean;
  onToggleSensor: (key: SensorKey) => void;
  onSelectEvent: (ev: RibbonEvent) => void;
  onContinue: () => void;
  onOpenArea: (area: AreaId) => void;
  onOpenMission: () => void;
  onStartTour: () => void;
}

const SENSOR_LABELS: Array<{ key: SensorKey; label: string }> = [
  { key: 'egress4443', label: 'TLS/4443 egress' },
  { key: 'etlParser', label: 'App log ETL' },
  { key: 'cloudWebhook', label: 'Cloud webhook' },
  { key: 'ps4104', label: 'PS ScriptBlock 4104' },
];

export function HomeViewV2({
  ribbonEvents,
  selectedEventId,
  sensors,
  solvedCount,
  pinnedCount,
  incidentResolved,
  onToggleSensor,
  onSelectEvent,
  onContinue,
  onOpenArea,
  onOpenMission,
  onStartTour,
}: HomeViewV2Props) {
  return (
    <div className="v2-home">
      <section className="v2-home-hero" aria-labelledby="home-title">
        <div className="v2-home-meta">
          <Badge tone={incidentResolved ? 'ok' : 'attacker'}>
            {incidentResolved ? 'Closed · Verified' : 'Active training case'}
          </Badge>
          <Badge tone="neutral">INC-2026-0419</Badge>
          <Badge tone="neutral">Simulated</Badge>
        </div>

        <h1 id="home-title" className="v2-home-title v2-vt-active-title">
          Operation Quiet Ledger
        </h1>

        <p className="v2-home-sentence">
          A Quasar-style .NET RAT beaconed out from <code className="ui-evidence">FIN-WKS-042</code> over port 4443 while the firewall only blocked legacy port 6667 and cloud audit logs lagged by 14 minutes.
        </p>

        <div className="v2-home-actions">
          <Button variant="primary" onClick={onContinue}>
            <span>Continue investigation</span>
            <ArrowRight size={16} aria-hidden="true" />
          </Button>
          <Button variant="ghost" onClick={onOpenMission}>
            <Target size={15} aria-hidden="true" />
            <span>Hunt Quiz ({solvedCount}/3)</span>
          </Button>
          <Button variant="ghost" onClick={onStartTour}>
            <Compass size={15} aria-hidden="true" />
            <span>4-step tour</span>
          </Button>
        </div>
      </section>

      {/* Signature Element: 27-event Incident Ribbon */}
      <Panel>
        <div className="ui-panel-head">
          <div>
            <h2 className="v2-h2">Incident timeline</h2>
            <p className="v2-label" style={{ margin: '2px 0 0' }}>
              All {ribbonEvents.length} simulated events in time order. Select any tick to open it in the Inspector.
            </p>
          </div>
        </div>

        <IncidentRibbon
          events={ribbonEvents}
          selectedId={selectedEventId}
          onSelect={onSelectEvent}
        />

        <div style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 8 }}>
          <span className="v2-label">Turn sensors on to lift blind-spot hatching:</span>
          <div className="v2-sensor-strip" role="group" aria-label="Sensor visibility toggles">
            {SENSOR_LABELS.map((s) => {
              const on = sensors[s.key];
              return (
                <button
                  key={s.key}
                  type="button"
                  className="v2-sensor-btn"
                  aria-pressed={on}
                  onClick={() => onToggleSensor(s.key)}
                >
                  {on ? <Eye size={14} aria-hidden="true" /> : <EyeOff size={14} aria-hidden="true" />}
                  <span>{s.label}</span>
                </button>
              );
            })}
          </div>
        </div>
      </Panel>

      {/* Quiet secondary workspace ledger */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }} aria-labelledby="areas-heading">
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
          <h2 id="areas-heading" className="v2-h2">Workspace areas</h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, fontSize: 'var(--v2-text-xs)', color: 'var(--v2-text-muted)' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              <Pin size={13} aria-hidden="true" /> {pinnedCount} pinned
            </span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              <CheckCircle2 size={13} aria-hidden="true" /> {solvedCount}/3 quiz
            </span>
          </div>
        </div>

        <div className="v2-ledger-list">
          {AREAS.filter((a) => a.id !== 'home').map((area) => {
            const Icon = area.icon;
            return (
              <button
                key={area.id}
                type="button"
                className="v2-ledger-row"
                onClick={() => onOpenArea(area.id)}
              >
                <div className="v2-ledger-row-left">
                  <Icon size={17} aria-hidden="true" />
                  <div style={{ minWidth: 0 }}>
                    <div className="v2-ledger-title">{area.label}</div>
                    <div className="v2-ledger-sub">{area.summary}</div>
                  </div>
                </div>
                <ArrowRight size={15} aria-hidden="true" style={{ color: 'var(--v2-text-muted)', flexShrink: 0 }} />
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
}
