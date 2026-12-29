import { ArrowLeft, ArrowRight, X } from 'lucide-react';
import { Badge, Button } from '../ui';
import { useFocusRestore } from '../../utils/motion';

const STEPS = [
  {
    title: '1. Read the Incident Ribbon',
    body: 'All 27 simulated events appear in chronological order. Hatched diagonal ticks mark sensor blind spots — toggle sensors on Home to lift the hatch and see what automated alerts missed.',
  },
  {
    title: '2. Navigate 6 calm areas',
    body: 'Everything from the 18-tool workbench lives under Home, Brain, Investigate, Respond, Harden, and Toolbox. On phones, use the bottom bar and More sheet. Jump anywhere fast with Ctrl/Cmd+K.',
  },
  {
    title: '3. Inspect & ask Sentinel AI',
    body: 'Clicking any event tick or IOC opens the unified Inspector on the right (a bottom sheet on phones) with raw evidence, parsed fields, ATT&CK mapping, defanged copy, and Pin to case. Sentinel AI and Hunt Quiz share the same panel.',
  },
  {
    title: '4. Know what is simulated',
    body: 'Built-in telemetry (INC-2026-0419) uses RFC-reserved .example and TEST-NET indicators. Actions requiring Python display "Needs local server" when opened offline or on GitHub Pages. Replay this tour anytime.',
  },
];

export function TourOverlay({
  open,
  step,
  onStep,
  onClose,
}: {
  open: boolean;
  step: number;
  onStep: (next: number) => void;
  onClose: () => void;
}) {
  useFocusRestore(open);
  if (!open) return null;
  const current = STEPS[Math.max(0, Math.min(STEPS.length - 1, step))];
  const isLast = step >= STEPS.length - 1;

  return (
    <div
      className="v2-modal-backdrop"
      style={{ alignItems: 'center', padding: 16 }}
      role="dialog"
      aria-modal="true"
      aria-label="First-run tour"
      onClick={onClose}
    >
      <div className="v2-modal" style={{ width: 'min(520px, 100%)' }} onClick={(e) => e.stopPropagation()}>
        <div className="v2-modal-head">
          <Badge tone="defender">Step {step + 1} of {STEPS.length}</Badge>
          <Button iconOnly variant="ghost" onClick={onClose} aria-label="Skip tour">
            <X size={16} aria-hidden="true" />
          </Button>
        </div>

        <div style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: 12 }}>
          <h2 className="v2-h2">{current.title}</h2>
          <p className="v2-prose" style={{ margin: 0, fontSize: 'var(--v2-text-base)', lineHeight: 1.6 }}>
            {current.body}
          </p>

          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, paddingTop: 12, borderTop: '1px solid var(--v2-border-subtle)' }}>
            <Button variant="ghost" onClick={onClose}>
              Skip tour
            </Button>
            <div style={{ display: 'flex', gap: 8 }}>
              {step > 0 && (
                <Button onClick={() => onStep(step - 1)}>
                  <ArrowLeft size={14} aria-hidden="true" />
                  <span>Back</span>
                </Button>
              )}
              <Button
                variant="primary"
                onClick={() => (isLast ? onClose() : onStep(step + 1))}
              >
                <span>{isLast ? 'Start investigating' : 'Next'}</span>
                {!isLast && <ArrowRight size={14} aria-hidden="true" />}
              </Button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
