import {
  PanelLeftClose,
  PanelLeftOpen,
  MoreHorizontal,
  Sparkles,
  Keyboard,
  Compass,
  Target,
  X,
} from 'lucide-react';
import { AREAS, type AreaId } from '../../config/navigation';
import { Button, ThemeSwitch } from '../ui';
import type { ThemeChoice } from '../../hooks/useTheme';
import { useFocusRestore } from '../../utils/motion';

interface AppRailProps {
  activeArea: AreaId;
  collapsed: boolean;
  moreOpen: boolean;
  theme: ThemeChoice;
  solvedCount: number;
  onSelectArea: (area: AreaId) => void;
  onToggleCollapsed: () => void;
  onToggleMore: (open: boolean) => void;
  onOpenAi: () => void;
  onOpenMission: () => void;
  onOpenShortcuts: () => void;
  onStartTour: () => void;
  onThemeChange: (t: ThemeChoice) => void;
}

const MOBILE_PRIMARY: AreaId[] = ['home', 'brain', 'investigate', 'respond'];

export function AppRail({
  activeArea,
  collapsed,
  moreOpen,
  theme,
  solvedCount,
  onSelectArea,
  onToggleCollapsed,
  onToggleMore,
  onOpenAi,
  onOpenMission,
  onOpenShortcuts,
  onStartTour,
  onThemeChange,
}: AppRailProps) {
  useFocusRestore(moreOpen);
  return (
    <>
      {/* Desktop collapsible navigation rail */}
      <aside className={`v2-rail ${collapsed ? 'collapsed' : ''}`} aria-label="Primary navigation">
        <div className="v2-rail-list">
          {AREAS.map((area) => {
            const Icon = area.icon;
            const current = activeArea === area.id;
            return (
              <button
                key={area.id}
                id={`nav-area-${area.id}`}
                type="button"
                className="v2-rail-item"
                aria-current={current ? 'page' : undefined}
                title={collapsed ? `${area.label} (${area.shortcut})` : area.summary}
                onClick={() => onSelectArea(area.id)}
              >
                <Icon size={17} aria-hidden="true" />
                {!collapsed && <span>{area.label}</span>}
              </button>
            );
          })}
        </div>

        <div className="v2-rail-footer">
          <button
            type="button"
            className="v2-rail-item"
            title="Sentinel AI side panel"
            onClick={onOpenAi}
          >
            <Sparkles size={17} aria-hidden="true" />
            {!collapsed && <span>Sentinel AI</span>}
          </button>

          <button
            type="button"
            className="v2-rail-item"
            title="Replay 4-step tour"
            onClick={onStartTour}
          >
            <Compass size={17} aria-hidden="true" />
            {!collapsed && <span>Tour</span>}
          </button>

          <button
            type="button"
            className="v2-rail-item"
            title="Keyboard shortcuts (?)"
            onClick={onOpenShortcuts}
          >
            <Keyboard size={17} aria-hidden="true" />
            {!collapsed && <span>Shortcuts</span>}
          </button>

          <button
            type="button"
            className="v2-rail-item"
            aria-label={collapsed ? 'Expand navigation rail' : 'Collapse navigation rail'}
            onClick={onToggleCollapsed}
          >
            {collapsed ? <PanelLeftOpen size={17} aria-hidden="true" /> : <PanelLeftClose size={17} aria-hidden="true" />}
            {!collapsed && <span>Collapse</span>}
          </button>
        </div>
      </aside>

      {/* Mobile bottom bar (< 860px) */}
      <nav className="v2-bottom-bar" aria-label="Mobile navigation">
        {MOBILE_PRIMARY.map((id) => {
          const area = AREAS.find((a) => a.id === id)!;
          const Icon = area.icon;
          return (
            <button
              key={id}
              type="button"
              className="v2-bottom-btn"
              aria-current={activeArea === id ? 'page' : undefined}
              onClick={() => {
                onToggleMore(false);
                onSelectArea(id);
              }}
            >
              <Icon size={18} aria-hidden="true" />
              <span>{area.shortLabel}</span>
            </button>
          );
        })}
        <button
          type="button"
          className="v2-bottom-btn"
          aria-expanded={moreOpen}
          aria-current={activeArea === 'harden' || activeArea === 'toolbox' ? 'page' : undefined}
          onClick={() => onToggleMore(!moreOpen)}
        >
          <MoreHorizontal size={18} aria-hidden="true" />
          <span>More</span>
        </button>
      </nav>

      {/* Mobile "More" bottom sheet */}
      {moreOpen && (
        <div
          className="v2-modal-backdrop"
          style={{ alignItems: 'flex-end', padding: 0 }}
          onClick={() => onToggleMore(false)}
          role="dialog"
          aria-modal="true"
          aria-label="More areas and actions"
        >
          <div
            className="v2-modal v2-sheet-modal"
            style={{
              width: '100%',
              borderBottomLeftRadius: 0,
              borderBottomRightRadius: 0,
              paddingBottom: 'calc(16px + env(safe-area-inset-bottom))',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="v2-sheet-handle" aria-hidden="true"><span /></div>
            <div className="v2-modal-head">
              <strong style={{ fontSize: 'var(--v2-text-md)' }}>More areas &amp; controls</strong>
              <Button iconOnly variant="ghost" aria-label="Close menu" onClick={() => onToggleMore(false)}>
                <X size={18} aria-hidden="true" />
              </Button>
            </div>
            <div style={{ padding: '12px 16px', display: 'flex', flexDirection: 'column', gap: 8 }}>
              {AREAS.filter((a) => !MOBILE_PRIMARY.includes(a.id)).map((area) => {
                const Icon = area.icon;
                return (
                  <button
                    key={area.id}
                    type="button"
                    className="v2-rail-item"
                    style={{ minHeight: 44, border: '1px solid var(--v2-border-subtle)', background: 'var(--v2-inset)' }}
                    onClick={() => {
                      onSelectArea(area.id);
                      onToggleMore(false);
                    }}
                  >
                    <Icon size={18} aria-hidden="true" />
                    <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0 }}>
                      <span style={{ color: 'var(--v2-text-primary)' }}>{area.label}</span>
                      <span style={{ fontSize: 12, color: 'var(--v2-text-muted)', whiteSpace: 'normal' }}>{area.summary}</span>
                    </div>
                  </button>
                );
              })}

              <div className="v2-action-grid" style={{ marginTop: 4 }}>
                <Button variant="defender" onClick={() => { onToggleMore(false); onOpenAi(); }}>
                  <Sparkles size={15} aria-hidden="true" />
                  <span>Sentinel AI</span>
                </Button>
                <Button onClick={() => { onToggleMore(false); onOpenMission(); }}>
                  <Target size={15} aria-hidden="true" />
                  <span>Hunt Quiz ({solvedCount}/3)</span>
                </Button>
                <Button onClick={() => { onToggleMore(false); onStartTour(); }}>
                  <Compass size={15} aria-hidden="true" />
                  <span>4-step tour</span>
                </Button>
                <Button onClick={() => { onToggleMore(false); onOpenShortcuts(); }}>
                  <Keyboard size={15} aria-hidden="true" />
                  <span>Shortcuts</span>
                </Button>
              </div>

              <div style={{ paddingTop: 8, borderTop: '1px solid var(--v2-border-subtle)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                <span className="v2-label">Appearance</span>
                <ThemeSwitch value={theme} onChange={onThemeChange} />
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
