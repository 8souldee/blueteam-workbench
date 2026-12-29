import {
  Home,
  Brain,
  Search,
  ShieldCheck,
  ShieldAlert,
  Wrench,
  type LucideIcon,
} from 'lucide-react';
export type ViewId =
  | 'overview'
  | 'brain'
  | 'killchain'
  | 'graph'
  | 'siem'
  | 'dfir'
  | 'triage'
  | 'hunt'
  | 'detection'
  | 'warroom'
  | 'deception'
  | 'cases'
  | 'scenarios'
  | 'purple'
  | 'pentest'
  | 'asm'
  | 'utils'
  | 'forensic'
  | 'deck'
  | 'osint'
  | 'arsenal'
  | 'ai';

export type AreaId = 'home' | 'brain' | 'investigate' | 'respond' | 'harden' | 'toolbox';
export type RightTab = 'inspector' | 'ai' | 'mission';

export interface SubTabDef {
  id: ViewId;
  label: string;
  shortLabel: string;
  description: string;
  needsServer?: boolean;
}

export interface AreaDef {
  id: AreaId;
  label: string;
  shortLabel: string;
  icon: LucideIcon;
  defaultView: ViewId;
  summary: string;
  shortcut: string;
  subTabs: SubTabDef[];
}

export const AREAS: AreaDef[] = [
  {
    id: 'home',
    label: 'Home',
    shortLabel: 'Home',
    icon: Home,
    defaultView: 'overview',
    summary: 'Incident brief, 27-event timeline ribbon, and quick resume.',
    shortcut: 'g h',
    subTabs: [
      { id: 'overview', label: 'Command Overview', shortLabel: 'Overview', description: 'Case brief and primary action' },
    ],
  },
  {
    id: 'brain',
    label: 'Brain',
    shortLabel: 'Brain',
    icon: Brain,
    defaultView: 'brain',
    summary: 'Session replay, Red vs. Blue kill-chain, and exposure graph.',
    shortcut: 'g b',
    subTabs: [
      { id: 'brain', label: 'Live Session Brain', shortLabel: 'Live Brain', description: 'Replay timeline & blind-spot toggles' },
      { id: 'killchain', label: 'Kill-Chain Comparator', shortLabel: 'Kill-Chain', description: 'Red attack path vs. Blue visibility' },
      { id: 'graph', label: 'Exposure Graph', shortLabel: 'Graph', description: 'Attack path choke points' },
    ],
  },
  {
    id: 'investigate',
    label: 'Investigate',
    shortLabel: 'Investigate',
    icon: Search,
    defaultView: 'siem',
    summary: 'SIEM console, DFIR lab, Detection Studio, triage, and hunting.',
    shortcut: 'g i',
    subTabs: [
      { id: 'siem', label: 'SIEM Console', shortLabel: 'SIEM', description: 'Events across 5 feeds & ETL toggle' },
      { id: 'dfir', label: 'DFIR & Malware Lab', shortLabel: 'DFIR', description: 'CyberChef, Wireshark, FTK, VT, Ghidra' },
      { id: 'detection', label: 'Detection Studio (Sigma)', shortLabel: 'Detection', description: 'Live Sigma subset -> SPL / Elastic / KQL' },
      { id: 'triage', label: 'Universal Drop-Box', shortLabel: 'Triage', description: 'Offline static file, URL & hash triage' },
      { id: 'hunt', label: 'Threat Hunt / FIM', shortLabel: 'Hunt', description: 'Bulk logs, email headers, FIM diff' },
    ],
  },
  {
    id: 'respond',
    label: 'Respond',
    shortLabel: 'Respond',
    icon: ShieldAlert,
    defaultView: 'warroom',
    summary: 'Cases, reports, training scenarios, war room, and deception.',
    shortcut: 'g r',
    subTabs: [
      { id: 'warroom', label: 'War Room & Compliance', shortLabel: 'War Room', description: 'IR runbook, NIST/CIS/SOC2 & CERT-In', needsServer: true },
      { id: 'cases', label: 'Cases & Reports', shortLabel: 'Cases', description: 'Multi-case, chain of custody, STIX & PDF' },
      { id: 'scenarios', label: 'Scenarios & Training', shortLabel: 'Scenarios', description: '3 JSON cases + custom import & quiz' },
      { id: 'deception', label: 'Deception & Blast Radius', shortLabel: 'Deception', description: 'Canaries, tripwires & correlator' },
    ],
  },
  {
    id: 'harden',
    label: 'Harden',
    shortLabel: 'Harden',
    icon: ShieldCheck,
    defaultView: 'purple',
    summary: 'Purple-team coverage, pentest workspace, and attack surface checks.',
    shortcut: 'g a',
    subTabs: [
      { id: 'purple', label: 'Purple Team & Breaches', shortLabel: 'Purple', description: 'MITRE coverage & AI guardrails', needsServer: true },
      { id: 'pentest', label: 'Pentest Workspace', shortLabel: 'Pentest', description: 'Authorized PTES/OWASP checklist' },
      { id: 'asm', label: 'ASM & Supply Chain', shortLabel: 'ASM', description: 'Typosquats, KEV/EPSS & OSV checks' },
    ],
  },
  {
    id: 'toolbox',
    label: 'Toolbox',
    shortLabel: 'Toolbox',
    icon: Wrench,
    defaultView: 'utils',
    summary: 'SecOps utilities, 8 offline forensic tools, command deck, and OSINT.',
    shortcut: 'g t',
    subTabs: [
      { id: 'utils', label: 'SecOps Utilities', shortLabel: 'Utilities', description: 'JWT, headers, CIDR, CVSS & Sigma/YARA' },
      { id: 'forensic', label: '8 Offline DFIR Tools', shortLabel: 'Forensics', description: 'Timestamps, X.509, URL, DGA, EID, diff, hash' },
      { id: 'deck', label: 'Command Deck (Sim)', shortLabel: 'Deck', description: 'Simulated Kali shell, Nmap & Burp' },
      { id: 'osint', label: 'OSINT Hub', shortLabel: 'OSINT', description: 'Passive links & HIBP metadata CLI' },
      { id: 'arsenal', label: 'Python & Tool Matrix', shortLabel: 'Matrix', description: 'ETL script & 24-tool reference' },
    ],
  },
];

export const VIEW_TO_AREA: Record<ViewId, AreaId> = {
  overview: 'home',
  brain: 'brain',
  killchain: 'brain',
  graph: 'brain',
  siem: 'investigate',
  dfir: 'investigate',
  detection: 'investigate',
  triage: 'investigate',
  hunt: 'investigate',
  warroom: 'respond',
  cases: 'respond',
  scenarios: 'respond',
  deception: 'respond',
  purple: 'harden',
  pentest: 'harden',
  asm: 'harden',
  utils: 'toolbox',
  forensic: 'toolbox',
  deck: 'toolbox',
  osint: 'toolbox',
  arsenal: 'toolbox',
  ai: 'home',
};

export interface ParsedRoute {
  isStyleguide: boolean;
  area: AreaId;
  view: ViewId;
  openAiPanel: boolean;
}

export function parseHashRoute(hash: string): ParsedRoute {
  const clean = hash.replace(/^#\/?/, '').trim().toLowerCase();
  if (!clean) {
    return { isStyleguide: false, area: 'home', view: 'overview', openAiPanel: false };
  }
  if (clean === 'styleguide') {
    return { isStyleguide: true, area: 'home', view: 'overview', openAiPanel: false };
  }
  if (clean === 'ai' || clean === 'sentinel') {
    return { isStyleguide: false, area: 'home', view: 'overview', openAiPanel: true };
  }

  const [seg0, seg1] = clean.split('/');
  const matchedArea = AREAS.find((a) => a.id === seg0);
  if (matchedArea) {
    if (seg1) {
      const sub = matchedArea.subTabs.find((s) => s.id === seg1);
      if (sub) {
        return { isStyleguide: false, area: matchedArea.id, view: sub.id, openAiPanel: false };
      }
    }
    return { isStyleguide: false, area: matchedArea.id, view: matchedArea.defaultView, openAiPanel: false };
  }

  // Legacy direct view IDs (#/siem, #/dfir, #/deck, etc.)
  const allViews = Object.keys(VIEW_TO_AREA) as ViewId[];
  if (allViews.includes(seg0 as ViewId)) {
    const viewId = seg0 as ViewId;
    return { isStyleguide: false, area: VIEW_TO_AREA[viewId], view: viewId, openAiPanel: false };
  }

  return { isStyleguide: false, area: 'home', view: 'overview', openAiPanel: false };
}

export function formatHashForView(view: ViewId): string {
  if (view === 'overview') return '#/home';
  if (view === 'ai') return '#/ai';
  const area = VIEW_TO_AREA[view];
  const areaDef = AREAS.find((a) => a.id === area);
  if (!areaDef || areaDef.defaultView === view) {
    return `#/${area}`;
  }
  return `#/${area}/${view}`;
}

export function getAreaDef(area: AreaId): AreaDef {
  return AREAS.find((a) => a.id === area) ?? AREAS[0];
}
