import { Menu, ShieldAlert, ShieldCheck, Target, Clock, PanelRightOpen, PanelRightClose, Search } from 'lucide-react';

interface HeaderProps {
  incidentResolved: boolean;
  elapsedSec: number;
  solvedCount: number;
  missionOpen: boolean;
  onToggleMission: () => void;
  onToggleMobileNav: () => void;
  onOpenPalette: () => void;
}

function formatTimer(sec: number): string {
  const m = Math.floor(sec / 60).toString().padStart(2, '0');
  const s = (sec % 60).toString().padStart(2, '0');
  return `${m}:${s}`;
}

export function Header({
  incidentResolved,
  elapsedSec,
  solvedCount,
  missionOpen,
  onToggleMission,
  onToggleMobileNav,
  onOpenPalette,
}: HeaderProps) {
  return (
    <header className="app-header">
      <div className="header-left">
        <button
          id="btn-mobile-menu"
          className="btn btn-icon mobile-menu-btn"
          onClick={onToggleMobileNav}
          aria-label="Open navigation menu"
        >
          <Menu size={18} />
        </button>

        <div className="brand">
          <div className="brand-mark">
            {incidentResolved ? <ShieldCheck size={18} className="text-emerald" /> : <ShieldAlert size={18} />}
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="brand-title">BlueTeam Workbench</div>
            <div className="brand-sub">SOC, DFIR &amp; Incident Response Simulator</div>
          </div>
        </div>

        <span className={`incident-chip ${incidentResolved ? 'resolved' : ''}`}>
          <span className="pulse-dot" />
          {incidentResolved ? 'INC-2026-0419 CLOSED · SIM' : 'INC-2026-0419 · SIMULATED'}
        </span>
      </div>

      <div className="header-right">
        <button
          id="btn-open-palette"
          className="btn btn-sm"
          onClick={onOpenPalette}
          title="Quick jump (Ctrl+K / Cmd+K)"
          aria-label="Quick search"
        >
          <Search size={13} className="text-cyan" />
          <span className="mono palette-kbd" style={{ fontSize: 11, color: 'var(--text-muted)' }}>⌘K</span>
        </button>

        <div className="header-stat" title="Active investigation timer">
          <Clock size={13} className="text-cyan" />
          <span>{formatTimer(elapsedSec)}</span>
        </div>

        <button
          id="btn-toggle-mission"
          className={`btn btn-sm ${solvedCount === 3 ? 'btn-emerald' : 'btn-cyan'}`}
          onClick={onToggleMission}
          aria-expanded={missionOpen}
        >
          <Target size={14} />
          <span>Hunt ({solvedCount}/3)</span>
          {missionOpen ? <PanelRightClose size={14} /> : <PanelRightOpen size={14} />}
        </button>
      </div>
    </header>
  );
}
