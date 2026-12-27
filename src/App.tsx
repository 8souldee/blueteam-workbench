import { useEffect, useState } from 'react';
import { Header } from './components/Header';
import { SidebarNav, type ViewId } from './components/SidebarNav';
import { MissionSidebar } from './components/MissionSidebar';
import { OverviewView } from './components/OverviewView';
import { KillChainView } from './components/KillChainView';
import { SiemConsoleView } from './components/SiemConsoleView';
import { DfirLabView } from './components/DfirLabView';
import { ArsenalView } from './components/ArsenalView';
import { UniversalTriageView } from './components/UniversalTriageView';
import { ExposureGraphView } from './components/ExposureGraphView';
import { CommandDeckView } from './components/CommandDeckView';
import { AiEngineView } from './components/AiEngineView';
import { UtilitiesView } from './components/UtilitiesView';
import { PurpleBreachView } from './components/PurpleBreachView';
import { ThreatHuntView } from './components/ThreatHuntView';
import { PentestWorkspaceView } from './components/PentestWorkspaceView';
import { OsintHubView } from './components/OsintHubView';
import { SupplyChainAsmView } from './components/SupplyChainAsmView';
import { DeceptionLabView } from './components/DeceptionLabView';
import { WarRoomView } from './components/WarRoomView';
import { LiveBrainView } from './components/LiveBrainView';
import { CommandPalette } from './components/CommandPalette';
import { StyleguideView } from './components/StyleguideView';
import { applyTheme, loadThemeChoice } from './hooks/useTheme';
import { MISSION_OBJECTIVES } from './data/missionConfig';

const STORAGE_KEY = 'btw_mission_state_v1';

function loadMissionState(): { solved: Record<string, boolean>; values: Record<string, string> } {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { solved: {}, values: {} };
    const parsed = JSON.parse(raw);
    return { solved: parsed.solved ?? {}, values: parsed.values ?? {} };
  } catch {
    return { solved: {}, values: {} };
  }
}

export function App() {
  const [view, setView] = useState<ViewId>('overview');
  const [hash, setHash] = useState(() => (typeof window !== 'undefined' ? window.location.hash : ''));
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [missionOpen, setMissionOpen] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 1180 : true
  );
  const [elapsedSec, setElapsedSec] = useState(0);
  const [solved, setSolved] = useState<Record<string, boolean>>(() =>
    typeof window !== 'undefined' ? loadMissionState().solved : {}
  );
  const [values, setValues] = useState<Record<string, string>>(() =>
    typeof window !== 'undefined' ? loadMissionState().values : {}
  );
  const [chefIncoming, setChefIncoming] = useState<{ value: string; hint?: string; nonce: number } | null>(null);
  const [aiIncoming, setAiIncoming] = useState<{ text: string; nonce: number } | null>(null);

  useEffect(() => {
    applyTheme(loadThemeChoice());
    const onHash = () => setHash(window.location.hash);
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const solvedCount = MISSION_OBJECTIVES.filter((m) => solved[m.id]).length;
  const incidentResolved = solvedCount === MISSION_OBJECTIVES.length;

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify({ solved, values }));
    } catch {
      /* ignore quota / privacy mode errors */
    }
  }, [solved, values]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (incidentResolved) return;
    const t = window.setInterval(() => setElapsedSec((s) => s + 1), 1000);
    return () => window.clearInterval(t);
  }, [incidentResolved]);

  const handleSendToChef = (payload: string, hint?: string) => {
    setChefIncoming({ value: payload, hint, nonce: Date.now() });
    setView('dfir');
  };

  const handleSendToAi = (text: string) => {
    setAiIncoming({ text, nonce: Date.now() });
    setView('ai');
  };

  const handleSubmitObjective = (id: string) => {
    const obj = MISSION_OBJECTIVES.find((m) => m.id === id);
    if (!obj) return { ok: false, msg: 'Unknown objective.' };
    const val = values[id] ?? '';
    if (!val.trim()) return { ok: false, msg: 'Enter a finding from the logs or lab before verifying.' };
    if (obj.validate(val)) {
      setSolved((p) => ({ ...p, [id]: true }));
      return { ok: true, msg: 'Verified! IOC confirmed.' };
    }
    if (/^https?:\/\//i.test(val.trim()) && !val.toLowerCase().includes('.example')) {
      return {
        ok: false,
        msg: 'This box checks the built-in INC-2026-0419 training case (decode from SIEM/CyberChef/Ghidra). To triage your own URL or file, open Universal Drop-Box.',
      };
    }
    return { ok: false, msg: 'Not quite — check the Hint or cross-reference SIEM / CyberChef.' };
  };

  const handleResetMission = () => {
    setSolved({});
    setValues({});
    setElapsedSec(0);
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      /* ignore */
    }
  };

  if (hash === '#/styleguide') {
    return (
      <StyleguideView
        onExit={() => {
          window.location.hash = '';
        }}
      />
    );
  }

  return (
    <div className="app-shell">
      <Header
        incidentResolved={incidentResolved}
        elapsedSec={elapsedSec}
        solvedCount={solvedCount}
        missionOpen={missionOpen}
        onToggleMission={() => setMissionOpen((v) => !v)}
        onToggleMobileNav={() => setMobileNavOpen((v) => !v)}
        onOpenPalette={() => setPaletteOpen(true)}
      />

      <div className="app-body">
        <SidebarNav
          active={view}
          onSelect={setView}
          mobileOpen={mobileNavOpen}
          onCloseMobile={() => setMobileNavOpen(false)}
        />

        <main className="main-content">
          {view === 'overview' && (
            <OverviewView
              solvedCount={solvedCount}
              onNavigate={setView}
              onOpenMission={() => setMissionOpen(true)}
            />
          )}
          {view === 'brain' && <LiveBrainView onSendToAi={handleSendToAi} />}
          {view === 'killchain' && <KillChainView onNavigate={setView} />}
          {view === 'siem' && <SiemConsoleView onSendToChef={handleSendToChef} />}
          {view === 'dfir' && <DfirLabView incomingPayload={chefIncoming} />}
          {view === 'hunt' && <ThreatHuntView />}
          {view === 'deception' && <DeceptionLabView />}
          {view === 'warroom' && <WarRoomView />}
          {view === 'ai' && <AiEngineView incomingPrompt={aiIncoming} />}
          {view === 'purple' && <PurpleBreachView />}
          {view === 'pentest' && <PentestWorkspaceView />}
          {view === 'osint' && <OsintHubView />}
          {view === 'asm' && <SupplyChainAsmView />}
          {view === 'triage' && <UniversalTriageView />}
          {view === 'utils' && <UtilitiesView />}
          {view === 'graph' && <ExposureGraphView />}
          {view === 'deck' && <CommandDeckView />}
          {view === 'arsenal' && <ArsenalView />}
        </main>

        <MissionSidebar
          open={missionOpen}
          onClose={() => setMissionOpen(false)}
          solved={solved}
          values={values}
          onChangeValue={(id, val) => setValues((p) => ({ ...p, [id]: val }))}
          onSubmitObjective={handleSubmitObjective}
          onReset={handleResetMission}
        />
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setView}
        onOpenMission={() => setMissionOpen(true)}
        onSendToChef={handleSendToChef}
      />
    </div>
  );
}

export default App;
