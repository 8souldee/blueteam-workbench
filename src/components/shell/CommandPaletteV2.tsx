import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Search,
  ArrowRight,
  ShieldAlert,
  Sparkles,
  Wrench,
  Compass,
  Sun,
  X,
} from 'lucide-react';
import { AREAS, type AreaId } from '../../config/navigation';
import type { ViewId } from '../SidebarNav';
import { TOOL_ARSENAL } from '../../data/toolArsenal';
import { STATIC_IOC_INSPECTORS, type InspectorItem } from '../../utils/iocs';
import { SIEM_LOGS } from '../../data/incidentData';
import type { ThemeChoice } from '../../hooks/useTheme';
import { Badge, Button } from '../ui';
import { useFocusRestore } from '../../utils/motion';

interface PaletteEntry {
  id: string;
  group: 'Areas' | 'Views' | 'IOCs' | 'Actions' | 'Tools';
  label: string;
  hint: string;
  run: () => void;
}

interface CommandPaletteV2Props {
  open: boolean;
  onClose: () => void;
  onSelectArea: (area: AreaId) => void;
  onSelectView: (view: ViewId) => void;
  onInspectIoc: (item: InspectorItem) => void;
  onInspectLogId: (logId: string) => void;
  onOpenAi: () => void;
  onOpenMission: () => void;
  onStartTour: () => void;
  onReplayLaunch: () => void;
  onOpenShortcuts: () => void;
  onThemeChange: (t: ThemeChoice) => void;
}

export function CommandPaletteV2({
  open,
  onClose,
  onSelectArea,
  onSelectView,
  onInspectIoc,
  onInspectLogId,
  onOpenAi,
  onOpenMission,
  onStartTour,
  onReplayLaunch,
  onOpenShortcuts,
  onThemeChange,
}: CommandPaletteV2Props) {
  useFocusRestore(open);
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const items = useMemo<PaletteEntry[]>(() => {
    const actions: PaletteEntry[] = [
      { id: 'act-ai', group: 'Actions', label: 'Ask Sentinel AI', hint: 'Open context-aware AI side panel', run: onOpenAi },
      { id: 'act-mission', group: 'Actions', label: 'Open Hunt Quiz (INC-2026-0419)', hint: 'Verify 3 case IOCs', run: onOpenMission },
      { id: 'act-tour', group: 'Actions', label: 'Replay 4-step tour', hint: 'Walk through the Evidence Ledger shell', run: onStartTour },
      { id: 'act-launch', group: 'Actions', label: 'Replay launch ribbon', hint: 'Play the 1.15s Incident Ribbon intro', run: onReplayLaunch },
      { id: 'act-keys', group: 'Actions', label: 'Keyboard shortcuts', hint: 'Show ? shortcut reference', run: onOpenShortcuts },
      { id: 'act-light', group: 'Actions', label: 'Theme: Light', hint: 'Switch to editorial light mode', run: () => onThemeChange('light') },
      { id: 'act-dark', group: 'Actions', label: 'Theme: Dark', hint: 'Switch to true-black dark mode', run: () => onThemeChange('dark') },
      { id: 'act-sys', group: 'Actions', label: 'Theme: System', hint: 'Follow OS color scheme', run: () => onThemeChange('system') },
    ];

    const areas: PaletteEntry[] = AREAS.map((a) => ({
      id: `area-${a.id}`,
      group: 'Areas',
      label: a.label,
      hint: `${a.summary} (${a.shortcut})`,
      run: () => onSelectArea(a.id),
    }));

    const views: PaletteEntry[] = AREAS.flatMap((a) =>
      a.subTabs.map((s) => ({
        id: `view-${s.id}`,
        group: 'Views',
        label: s.label,
        hint: `${a.label} · ${s.description}`,
        run: () => onSelectView(s.id),
      }))
    );

    const iocs: PaletteEntry[] = [
      ...Object.entries(STATIC_IOC_INSPECTORS).map(([key, item]) => ({
        id: `ioc-${key}`,
        group: 'IOCs' as const,
        label: item.title,
        hint: `${item.subtitle} · Opens Inspector`,
        run: () => onInspectIoc(item),
      })),
      ...SIEM_LOGS.filter((l) => l.severity === 'CRITICAL').map((l) => ({
        id: `log-${l.id}`,
        group: 'IOCs' as const,
        label: `${l.id}: ${l.summary}`,
        hint: `${l.host} · ${l.source}`,
        run: () => onInspectLogId(l.id),
      })),
    ];

    const tools: PaletteEntry[] = TOOL_ARSENAL.slice(0, 14).map((t) => ({
      id: `tool-${t.name}`,
      group: 'Tools',
      label: t.name,
      hint: `${t.category} · ${t.team}`,
      run: () => onSelectView('arsenal'),
    }));

    return [...actions, ...areas, ...views, ...iocs, ...tools];
  }, [
    onInspectIoc,
    onInspectLogId,
    onOpenAi,
    onOpenMission,
    onOpenShortcuts,
    onReplayLaunch,
    onSelectArea,
    onSelectView,
    onStartTour,
    onThemeChange,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 16);
    return items
      .filter(
        (it) =>
          it.label.toLowerCase().includes(q) ||
          it.hint.toLowerCase().includes(q) ||
          it.group.toLowerCase().includes(q)
      )
      .slice(0, 20);
  }, [items, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setCursor(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    setCursor(0);
  }, [query]);

  if (!open) return null;

  const exec = (entry: PaletteEntry | undefined) => {
    if (!entry) return;
    entry.run();
    onClose();
  };

  return (
    <div
      className="v2-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={onClose}
    >
      <div className="v2-modal" onClick={(e) => e.stopPropagation()}>
        <div className="v2-modal-head">
          <Search size={16} aria-hidden="true" style={{ color: 'var(--v2-text-muted)', flexShrink: 0 }} />
          <input
            ref={inputRef}
            id="cmd-palette-input"
            className="v2-palette-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setCursor((c) => Math.min(filtered.length - 1, c + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setCursor((c) => Math.max(0, c - 1));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                exec(filtered[cursor]);
              }
            }}
            placeholder="Search areas, views, events, IOCs, or themes..."
            aria-label="Search command palette"
          />
          <Button iconOnly variant="ghost" onClick={onClose} aria-label="Close palette">
            <X size={16} aria-hidden="true" />
          </Button>
        </div>

        <div className="v2-palette-list" role="listbox">
          {filtered.map((item, idx) => {
            const active = idx === cursor;
            const Icon =
              item.group === 'IOCs'
                ? ShieldAlert
                : item.group === 'Actions'
                  ? item.label.startsWith('Theme:')
                    ? Sun
                    : Sparkles
                  : item.group === 'Tools'
                    ? Wrench
                    : Compass;
            return (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={active}
                className="v2-palette-item"
                onMouseEnter={() => setCursor(idx)}
                onClick={() => exec(item)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  <Icon size={15} aria-hidden="true" style={{ flexShrink: 0, color: 'var(--v2-text-muted)' }} />
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13, fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {item.label}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--v2-text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {item.hint}
                    </div>
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                  <Badge tone="neutral">{item.group}</Badge>
                  {active && <ArrowRight size={14} aria-hidden="true" />}
                </div>
              </button>
            );
          })}
          {filtered.length === 0 && (
            <div style={{ padding: 24, textAlign: 'center', fontSize: 13, color: 'var(--v2-text-muted)' }}>
              No matches for &ldquo;{query}&rdquo;.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
