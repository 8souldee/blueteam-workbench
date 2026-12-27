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
import { MISSION_OBJECTIVES } from './data/missionConfig';

export function App() {
  const [view, setView] = useState<ViewId>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [missionOpen, setMissionOpen] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 1180 : true
  );
  const [elapsedSec, setElapsedSec] = useState(0);
  const [solved, setSolved] = useState<Record<string, boolean>>({});
  const [values, setValues] = useState<Record<string, string>>({});
  const [chefIncoming, setChefIncoming] = useState<{ value: string; hint?: string; nonce: number } | null>(null);

  const solvedCount = MISSION_OBJECTIVES.filter((m) => solved[m.id]).length;
  const incidentResolved = solvedCount === MISSION_OBJECTIVES.length;

  useEffect(() => {
    if (incidentResolved) return;
    const t = window.setInterval(() => setElapsedSec((s) => s + 1), 1000);
    return () => window.clearInterval(t);
  }, [incidentResolved]);

  const handleSendToChef = (payload: string, hint?: string) => {
    setChefIncoming({ value: payload, hint, nonce: Date.now() });
    setView('dfir');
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
    return { ok: false, msg: 'Not quite — check the Hint or cross-reference SIEM / CyberChef.' };
  };

  const handleResetMission = () => {
    setSolved({});
    setValues({});
    setElapsedSec(0);
  };

  return (
    <div className="app-shell">
      <Header
        incidentResolved={incidentResolved}
        elapsedSec={elapsedSec}
        solvedCount={solvedCount}
        missionOpen={missionOpen}
        onToggleMission={() => setMissionOpen((v) => !v)}
        onToggleMobileNav={() => setMobileNavOpen((v) => !v)}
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
          {view === 'killchain' && <KillChainView onNavigate={setView} />}
          {view === 'siem' && <SiemConsoleView onSendToChef={handleSendToChef} />}
          {view === 'dfir' && <DfirLabView incomingPayload={chefIncoming} />}
          {view === 'hunt' && <ThreatHuntView />}
          {view === 'deception' && <DeceptionLabView />}
          {view === 'ai' && <AiEngineView />}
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
    </div>
  );
}

export default App;
