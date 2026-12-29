import { useEffect, useRef, useState, type CSSProperties } from 'react';
import { useAnimatedNumber } from '../../utils/motion';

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
  const animatedVisible = useAnimatedNumber(visibleCount, 300);
  const animatedBlind = useAnimatedNumber(blindCount, 300);
  const hasContained = events.some((e) => e.contained);

  // Track blind -> visible transitions to play a crisp clip-path hatch wipe
  const prevBlindRef = useRef<Map<string, boolean>>(new Map());
  const prevContainedRef = useRef(hasContained);
  const [wipingIds, setWipingIds] = useState<string[]>([]);
  const [sweeping, setSweeping] = useState(false);

  useEffect(() => {
    const newlyRevealed: string[] = [];
    for (const ev of events) {
      const wasBlind = prevBlindRef.current.get(ev.id);
      if (wasBlind === true && !ev.blind && !ev.contained) {
        newlyRevealed.push(ev.id);
      }
    }
    const nextMap = new Map<string, boolean>();
    for (const ev of events) nextMap.set(ev.id, ev.blind);
    prevBlindRef.current = nextMap;

    if (newlyRevealed.length > 0) {
      setWipingIds(newlyRevealed);
      const t = window.setTimeout(() => setWipingIds([]), 460);
      return () => window.clearTimeout(t);
    }
  }, [events]);

  useEffect(() => {
    if (!prevContainedRef.current && hasContained) {
      setSweeping(true);
      const t = window.setTimeout(() => setSweeping(false), 900);
      prevContainedRef.current = hasContained;
      return () => window.clearTimeout(t);
    }
    prevContainedRef.current = hasContained;
  }, [hasContained]);

  const trackStyle = { '--ribbon-count': Math.max(1, events.length) } as CSSProperties;

  return (
    <div className="ui-ribbon-wrap">
      <div
        className={`ui-ribbon-track ${compact ? 'compact' : ''} ${sweeping ? 'is-sweeping' : ''}`.trim()}
        style={trackStyle}
        role="group"
        aria-label={`Incident timeline ribbon: ${visibleCount} visible, ${blindCount} blind spots out of ${events.length} events`}
      >
        {events.map((ev, idx) => {
          const sevClass = `sev-${ev.severity.toLowerCase()}`;
          const stateClass = ev.contained ? 'is-contained' : ev.blind ? 'is-blind' : '';
          const selectedClass = selectedId === ev.id ? 'is-selected' : '';
          const statusWord = ev.contained ? 'Contained' : ev.blind ? 'Blind spot' : 'Visible';
          const isWiping = wipingIds.includes(ev.id);
          const tickStyle = { '--tick-idx': idx } as CSSProperties;

          return (
            <button
              key={ev.id}
              type="button"
              className={`ui-ribbon-tick ${sevClass} ${stateClass} ${selectedClass}`.trim()}
              style={tickStyle}
              title={`${ev.id} · ${ev.ts.replace('2026-12-26T', '')} · ${ev.severity} · ${statusWord} — ${ev.summary}`}
              aria-label={`${ev.id}, ${ev.severity}, ${statusWord}: ${ev.summary}`}
              aria-pressed={selectedId === ev.id}
              onClick={() => onSelect?.(ev)}
            >
              {isWiping && <span className="ui-ribbon-hatch-wipe" aria-hidden="true" />}
            </button>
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
            {animatedVisible}/{events.length} visible · {animatedBlind} blind
          </span>
        </div>
      )}
    </div>
  );
}
