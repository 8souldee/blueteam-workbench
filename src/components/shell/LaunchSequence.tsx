import { useEffect, type CSSProperties } from 'react';
import type { RibbonEvent } from '../ui/IncidentRibbon';
import { prefersReducedMotion } from '../../utils/motion';

interface LaunchSequenceProps {
  active: boolean;
  events: RibbonEvent[];
  onDone: () => void;
}

const LAUNCH_DURATION_MS = 1150;

export function LaunchSequence({ active, events, onDone }: LaunchSequenceProps) {
  useEffect(() => {
    if (!active) return;

    // Never autoplay under prefers-reduced-motion
    if (prefersReducedMotion()) {
      onDone();
      return;
    }

    const timer = window.setTimeout(onDone, LAUNCH_DURATION_MS);
    const onSkip = () => onDone();

    window.addEventListener('keydown', onSkip, { once: true });
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('keydown', onSkip);
    };
  }, [active, onDone]);

  if (!active || prefersReducedMotion()) return null;

  return (
    <div
      className="v2-launch"
      role="presentation"
      onClick={onDone}
      aria-label="Launching BlueTeam Workbench"
    >
      <div className="v2-launch-stage">
        <div className="v2-launch-title">BlueTeam Workbench</div>
        <div className="v2-launch-track" aria-hidden="true">
          {events.map((ev, idx) => {
            const sevClass = `sev-${ev.severity.toLowerCase()}`;
            const stateClass = ev.blind ? 'is-blind' : '';
            const style = { '--tick-idx': idx } as CSSProperties;
            return (
              <span
                key={ev.id}
                className={`v2-launch-tick ${sevClass} ${stateClass}`.trim()}
                style={style}
              />
            );
          })}
        </div>
        <div className="v2-launch-hint">INC-2026-0419 · Tap or press any key to skip</div>
      </div>
    </div>
  );
}
