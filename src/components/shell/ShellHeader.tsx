import {
  ShieldAlert,
  ShieldCheck,
  Search,
  PanelRightOpen,
  PanelRightClose,
  Sun,
  Moon,
  Monitor,
} from 'lucide-react';
import { IncidentRibbon, type RibbonEvent } from '../ui/IncidentRibbon';
import { Button, Kbd, ThemeSwitch } from '../ui';
import type { ThemeChoice } from '../../hooks/useTheme';

interface ShellHeaderProps {
  incidentResolved: boolean;
  ribbonEvents: RibbonEvent[];
  selectedEventId: string | null;
  solvedCount: number;
  rightOpen: boolean;
  theme: ThemeChoice;
  onThemeChange: (t: ThemeChoice) => void;
  onGoHome: () => void;
  onSelectEvent: (ev: RibbonEvent) => void;
  onOpenPalette: () => void;
  onToggleRight: () => void;
}

export function ShellHeader({
  incidentResolved,
  ribbonEvents,
  selectedEventId,
  solvedCount,
  rightOpen,
  theme,
  onThemeChange,
  onGoHome,
  onSelectEvent,
  onOpenPalette,
  onToggleRight,
}: ShellHeaderProps) {
  const cycleTheme = () => {
    const next: ThemeChoice = theme === 'dark' ? 'light' : theme === 'light' ? 'system' : 'dark';
    onThemeChange(next);
  };

  const ThemeIcon = theme === 'light' ? Sun : theme === 'dark' ? Moon : Monitor;

  return (
    <header className="v2-header">
      <div className="v2-header-left">
        <button
          type="button"
          className="v2-brand-btn"
          onClick={onGoHome}
          aria-label="BlueTeam Workbench Home"
        >
          <span className={`v2-brand-mark ${incidentResolved ? 'resolved' : ''}`} aria-hidden="true">
            {incidentResolved ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
          </span>
          <span className="v2-brand-name">BlueTeam Workbench</span>
        </button>

        <span
          className={`v2-case-chip ${incidentResolved ? 'resolved' : ''}`}
          title="Built-in fictional training scenario (RFC-reserved indicators)"
        >
          {incidentResolved ? 'INC-2026-0419 · Closed · Simulated' : 'INC-2026-0419 · Simulated'}
        </span>
      </div>

      <div className="v2-header-ribbon" aria-label="Compact incident timeline">
        <IncidentRibbon
          events={ribbonEvents}
          selectedId={selectedEventId}
          compact
          showLegend={false}
          onSelect={onSelectEvent}
        />
      </div>

      <div className="v2-header-right">
        <Button
          id="btn-open-palette"
          className="v2-search-trigger"
          onClick={onOpenPalette}
          aria-label="Open command palette (Ctrl+K)"
        >
          <Search size={15} aria-hidden="true" />
          <span className="v2-search-label">Search</span>
          <span className="v2-search-kbd"><Kbd>⌘K</Kbd></span>
        </Button>

        <div className="v2-theme-toggle-desktop">
          <ThemeSwitch value={theme} onChange={onThemeChange} />
        </div>

        <Button
          className="v2-theme-toggle-compact"
          iconOnly
          onClick={cycleTheme}
          aria-label={`Switch theme (current: ${theme})`}
          title={`Theme: ${theme}`}
        >
          <ThemeIcon size={16} aria-hidden="true" />
        </Button>

        <Button
          id="btn-toggle-right"
          variant={rightOpen ? 'defender' : 'default'}
          onClick={onToggleRight}
          aria-expanded={rightOpen}
          aria-label={`Toggle side panel (Mission ${solvedCount}/3)`}
        >
          {rightOpen ? <PanelRightClose size={15} aria-hidden="true" /> : <PanelRightOpen size={15} aria-hidden="true" />}
          <span className="v2-search-label">{solvedCount}/3</span>
        </Button>
      </div>
    </header>
  );
}
