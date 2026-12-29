import { X } from 'lucide-react';
import { Button, Kbd } from '../ui';
import { useFocusRestore } from '../../utils/motion';

const SHORTCUTS = [
  { keys: '⌘K / Ctrl+K', desc: 'Open command palette' },
  { keys: 'j / k', desc: 'Step forward / back through timeline events' },
  { keys: 'Enter', desc: 'Open Inspector for currently selected event' },
  { keys: 'Esc', desc: 'Close top layer (palette, dialog, sheet, or inspector)' },
  { keys: '?', desc: 'Toggle keyboard shortcuts help' },
  { keys: 'g h', desc: 'Go to Home' },
  { keys: 'g b', desc: 'Go to Brain' },
  { keys: 'g i', desc: 'Go to Investigate' },
  { keys: 'g r', desc: 'Go to Respond' },
  { keys: 'g a', desc: 'Go to Harden' },
  { keys: 'g t', desc: 'Go to Toolbox' },
];

export function ShortcutsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  useFocusRestore(open);
  if (!open) return null;
  return (
    <div
      className="v2-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard shortcuts"
      onClick={onClose}
    >
      <div className="v2-modal" style={{ width: 'min(480px, 100%)' }} onClick={(e) => e.stopPropagation()}>
        <div className="v2-modal-head">
          <h2 className="v2-h2" style={{ fontSize: 18 }}>Keyboard shortcuts</h2>
          <Button iconOnly variant="ghost" onClick={onClose} aria-label="Close shortcuts dialog">
            <X size={16} aria-hidden="true" />
          </Button>
        </div>
        <div style={{ padding: '12px 16px 16px', overflowY: 'auto' }}>
          <div className="v2-kv-list">
            {SHORTCUTS.map((s) => (
              <div
                key={s.keys}
                className="v2-kv-row"
                style={{ gridTemplateColumns: '132px minmax(0, 1fr)', alignItems: 'center' }}
              >
                <span><Kbd>{s.keys}</Kbd></span>
                <span style={{ color: 'var(--v2-text-secondary)' }}>{s.desc}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
