import {
  Activity,
  GitCompare,
  Database,
  Microscope,
  Terminal,
  FileSearch,
  Network,
  Code2,
  Shield,
  Lock,
  Sparkles,
  Swords,
  Wrench,
  SearchCode,
  ClipboardCheck,
  Globe,
  Layers,
  Eye,
  Flame,
  Brain,
} from 'lucide-react';

export type ViewId =
  | 'overview'
  | 'brain'
  | 'killchain'
  | 'siem'
  | 'dfir'
  | 'hunt'
  | 'deception'
  | 'warroom'
  | 'ai'
  | 'purple'
  | 'pentest'
  | 'osint'
  | 'asm'
  | 'triage'
  | 'utils'
  | 'graph'
  | 'deck'
  | 'arsenal';

interface SidebarNavProps {
  active: ViewId;
  onSelect: (id: ViewId) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const ITEMS: Array<{
  section?: string;
  id: ViewId;
  label: string;
  short: string;
  icon: typeof Activity;
  badge?: string;
  activeClass?: string;
}> = [
  { section: 'Incident Lab', id: 'overview', label: 'Command Overview', short: 'Home', icon: Activity, activeClass: 'active' },
  { id: 'brain', label: 'Live Brain & Replay', short: 'Brain', icon: Brain, badge: '1-OF-1', activeClass: 'active' },
  { id: 'killchain', label: 'Red vs. Blue Chain', short: 'Chain', icon: GitCompare, badge: '5', activeClass: 'active-crimson' },
  { id: 'siem', label: 'SIEM Log Console', short: 'SIEM', icon: Database, badge: '27', activeClass: 'active' },
  { id: 'dfir', label: 'DFIR & Malware Lab', short: 'DFIR', icon: Microscope, badge: '6', activeClass: 'active-amber' },
  { id: 'hunt', label: 'Threat Hunt & FIM', short: 'Hunt', icon: SearchCode, badge: '5', activeClass: 'active-emerald' },
  { id: 'deception', label: 'Deception & Canaries', short: 'Trap', icon: Eye, badge: 'LIVE', activeClass: 'active-crimson' },
  { id: 'warroom', label: 'War-Room & Compliance', short: 'IR', icon: Flame, badge: 'NEW', activeClass: 'active-coral' },
  { section: 'Unified SecOps', id: 'ai', label: 'Sentinel AI Engine', short: 'AI', icon: Sparkles, badge: '3.5', activeClass: 'active' },
  { id: 'purple', label: 'Purple-Team & 2026', short: 'Purple', icon: Swords, badge: 'OPS', activeClass: 'active-coral' },
  { id: 'pentest', label: 'Pentest & Reports', short: 'PTES', icon: ClipboardCheck, badge: '17', activeClass: 'active-coral' },
  { id: 'osint', label: 'OSINT & Breach Hub', short: 'OSINT', icon: Globe, badge: '14', activeClass: 'active' },
  { id: 'asm', label: 'ASM & Supply-Chain', short: 'ASM', icon: Layers, badge: 'KEV', activeClass: 'active-amber' },
  { id: 'triage', label: 'Universal Drop-Box', short: 'Triage', icon: FileSearch, badge: 'NEW', activeClass: 'active-emerald' },
  { id: 'utils', label: 'Crypto / JWT / Rules', short: 'Utils', icon: Wrench, badge: '7', activeClass: 'active' },
  { id: 'graph', label: 'Exposure Graph', short: 'Graph', icon: Network, activeClass: 'active-crimson' },
  { id: 'deck', label: 'Nmap / Burp / Kali', short: 'Deck', icon: Terminal, badge: 'SIM', activeClass: 'active-coral' },
  { section: 'Arsenal & ETL', id: 'arsenal', label: 'Python & Tool Matrix', short: 'Tools', icon: Code2, badge: '24', activeClass: 'active' },
];

export function SidebarNav({ active, onSelect, mobileOpen, onCloseMobile }: SidebarNavProps) {
  const handlePick = (id: ViewId) => {
    onSelect(id);
    onCloseMobile();
  };

  return (
    <>
      <div
        className={`drawer-backdrop ${mobileOpen ? 'open' : ''}`}
        onClick={onCloseMobile}
        aria-hidden="true"
      />
      <aside className={`nav-rail ${mobileOpen ? 'open' : ''}`} aria-label="Primary navigation">
        {ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.id;
          return (
            <div key={item.id}>
              {item.section && <div className="nav-section-label">{item.section}</div>}
              <button
                id={`nav-${item.id}`}
                className={`nav-item ${isActive ? item.activeClass ?? 'active' : ''}`}
                onClick={() => handlePick(item.id)}
              >
                <Icon size={16} />
                <span className="truncate">{item.label}</span>
                {item.badge && <span className="nav-badge">{item.badge}</span>}
              </button>
            </div>
          );
        })}

        <div className="nav-footer">
          <strong>
            <Lock size={12} /> Offline &amp; Zero-Key Ready
          </strong>
          <span>
            <Shield size={11} style={{ display: 'inline', marginRight: 4, verticalAlign: '-1px' }} />
            All IOCs use safe RFC-reserved `.example` &amp; TEST-NET addresses. Strictly defensive simulation.
          </span>
        </div>
      </aside>

      <nav className="mobile-bottom-nav" aria-label="Mobile navigation">
        {(['overview', 'siem', 'dfir', 'ai', 'deck'] as ViewId[]).map((id) => {
          const meta = ITEMS.find((i) => i.id === id)!;
          const Icon = meta.icon;
          return (
            <button
              key={id}
              className={active === id ? 'active' : ''}
              onClick={() => handlePick(id)}
            >
              <Icon size={17} />
              <span>{meta.short}</span>
            </button>
          );
        })}
      </nav>
    </>
  );
}
