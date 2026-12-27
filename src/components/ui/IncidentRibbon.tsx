import type { CSSProperties } from 'react';

export interface RibbonEvent {
  id: string;
  ts: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  summary: string;
  blind: boolean;
  contained?: boolean;
}

interface IncidentRibbonProps {
  events: RibbonEvent[];
  selectedId?: string | null;
  compact?: boolean;
  onSelect?: (event: RibbonEvent) => void;
  showLegend?: boolean;
}

export function IncidentRibbon({
  events,
  selectedId,
  compact = false,
  onSelect,
  showLegend = true,
}: IncidentRibbonProps) {
  const blindCount = events.filter((e) => e.blind && !e.contained).length;
  const visibleCount = events.length - blindCount;

  const trackStyle = { '--ribbon-count': Math.max(1, events.length) } as CSSProperties;

  return (
    <div className="ui-ribbon-wrap">
      <div
        className={`ui-ribbon-track ${compact ? 'compact' : ''}`}
        style={trackStyle}
        role="group"
        aria-label={`Incident timeline ribbon: ${visibleCount} visible, ${blindCount} blind spots out of ${events.length} events`}
      >
        {events.map((ev) => {
          const sevClass = `sev-${ev.severity.toLowerCase()}`;
          const stateClass = ev.contained ? 'is-contained' : ev.blind ? 'is-blind' : '';
          const selectedClass = selectedId === ev.id ? 'is-selected' : '';
          const statusWord = ev.contained ? 'Contained' : ev.blind ? 'Blind spot' : 'Visible';
          return (
            <button
              key={ev.id}
              type="button"
              className={`ui-ribbon-tick ${sevClass} ${stateClass} ${selectedClass}`.trim()}
              title={`${ev.id} · ${ev.ts.replace('2026-12-26T', '')} · ${ev.severity} · ${statusWord} — ${ev.summary}`}
              aria-label={`${ev.id}, ${ev.severity}, ${statusWord}: ${ev.summary}`}
              aria-pressed={selectedId === ev.id}
              onClick={() => onSelect?.(ev)}
            />
          );
        })}
      </div>

      {showLegend && !compact && (
        <div className="ui-ribbon-legend">
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px' }}>
            <span className="ui-legend-item">
              <span className="ui-legend-swatch" style={{ background: 'var(--v2-attacker)', borderColor: 'var(--v2-attacker)' }} />
              Critical
            </span>
            <span className="ui-legend-item">
              <span className="ui-legend-swatch" style={{ background: 'var(--v2-warn)', borderColor: 'var(--v2-warn)' }} />
              High / Medium
            </span>
            <span className="ui-legend-item">
              <span className="ui-legend-swatch blind" />
              Blind spot (hatched)
            </span>
            <span className="ui-legend-item">
              <span className="ui-legend-swatch" style={{ background: 'var(--v2-ok)', borderColor: 'var(--v2-ok)' }} />
              Contained
            </span>
          </div>
          <span className="v2-mono" style={{ color: 'var(--v2-text-secondary)' }}>
            {visibleCount}/{events.length} visible · {blindCount} blind
          </span>
        </div>
      )}
    </div>
  );
}
