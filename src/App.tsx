import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ViewId } from './config/navigation';
import { KillChainView } from './components/KillChainView';
import { SiemConsoleView } from './components/SiemConsoleView';
import { DfirLabView } from './components/DfirLabView';
import { ArsenalView } from './components/ArsenalView';
import { UniversalTriageView } from './components/UniversalTriageView';
import { ExposureGraphView } from './components/ExposureGraphView';
import { CommandDeckView } from './components/CommandDeckView';
import { UtilitiesView } from './components/UtilitiesView';
import { PurpleBreachView } from './components/PurpleBreachView';
import { ThreatHuntView } from './components/ThreatHuntView';
import { PentestWorkspaceView } from './components/PentestWorkspaceView';
import { OsintHubView } from './components/OsintHubView';
import { SupplyChainAsmView } from './components/SupplyChainAsmView';
import { DeceptionLabView } from './components/DeceptionLabView';
import { WarRoomView } from './components/WarRoomView';
import { BrainViewV2 } from './components/brain/BrainViewV2';
import { CasesWorkspaceView } from './components/cases/CasesWorkspaceView';
import { DetectionStudioView } from './components/investigate/DetectionStudioView';
import { ScenariosTrainingView } from './components/respond/ScenariosTrainingView';
import { OfflineForensicLabView } from './components/toolbox/OfflineForensicLabView';
import { StyleguideView } from './components/StyleguideView';
import {
  appendCustody,
  createInitialCases,
  sha256Hex,
  type CaseRecord,
} from './utils/caseWorkspace';
import { BUILT_IN_SCENARIOS, type TrainingScenario } from './data/scenarios';

import { ShellHeader } from './components/shell/ShellHeader';
import { AppRail } from './components/shell/AppRail';
import { HomeViewV2 } from './components/shell/HomeViewV2';
import { RightPanel } from './components/shell/RightPanel';
import { CommandPaletteV2 } from './components/shell/CommandPaletteV2';
import { ShortcutsDialog } from './components/shell/ShortcutsDialog';
import { TourOverlay } from './components/shell/TourOverlay';
import { LaunchSequence } from './components/shell/LaunchSequence';
import { Badge, Button, SegmentedControl } from './components/ui';
import type { RibbonEvent } from './components/ui/IncidentRibbon';
import { prefersReducedMotion, withViewTransition } from './utils/motion';

import {
  formatHashForView,
  getAreaDef,
  parseHashRoute,
  VIEW_TO_AREA,
  type AreaId,
  type RightTab,
} from './config/navigation';
import { useTheme } from './hooks/useTheme';
import { MISSION_OBJECTIVES } from './data/missionConfig';
import { SIEM_LOGS } from './data/incidentData';
import {
  buildInspectorFromLog,
  buildRibbonEvents,
  DEFAULT_SENSORS,
  isLocalServerLikely,
  type InspectorItem,
  type SensorKey,
  type SensorState,
} from './utils/iocs';

const MISSION_KEY = 'btw_mission_state_v1';
const PINNED_KEY = 'btw_pinned_v2';
const TOUR_KEY = 'btw_tour_done_v2';
const LAUNCH_KEY = 'btw_launch_done_v2';

function loadMissionState(): { solved: Record<string, boolean>; values: Record<string, string> } {
  try {
    const raw = window.localStorage.getItem(MISSION_KEY);
    if (!raw) return { solved: {}, values: {} };
    const parsed = JSON.parse(raw);
    return { solved: parsed.solved ?? {}, values: parsed.values ?? {} };
  } catch {
    return { solved: {}, values: {} };
  }
}

function loadPinnedIds(): string[] {
  try {
    const raw = window.localStorage.getItem(PINNED_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function isTypingTarget(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  const tag = el.tagName.toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || el.isContentEditable;
}

export function App() {
  const { choice: theme, setChoice: setTheme } = useTheme();

  const initialRoute = useMemo(
    () => (typeof window !== 'undefined' ? parseHashRoute(window.location.hash) : parseHashRoute('')),
    []
  );

  const [isStyleguide, setIsStyleguide] = useState(initialRoute.isStyleguide);
  const [view, setView] = useState<ViewId>(initialRoute.view);
  const [area, setArea] = useState<AreaId>(initialRoute.area);

  const [launchOpen, setLaunchOpen] = useState(() => {
    if (typeof window === 'undefined' || initialRoute.isStyleguide || prefersReducedMotion()) return false;
    try {
      return window.sessionStorage.getItem(LAUNCH_KEY) !== '1';
    } catch {
      return false;
    }
  });
  const [railCollapsed, setRailCollapsed] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [tourOpen, setTourOpen] = useState(() => {
    if (typeof window === 'undefined' || initialRoute.isStyleguide) return false;
    try {
      return window.localStorage.getItem(TOUR_KEY) !== '1';
    } catch {
      return false;
    }
  });
  const [tourStep, setTourStep] = useState(0);

  const [rightOpen, setRightOpen] = useState(() =>
    initialRoute.openAiPanel || (typeof window !== 'undefined' ? window.innerWidth >= 1180 : true)
  );
  const [rightTab, setRightTab] = useState<RightTab>(
    initialRoute.openAiPanel ? 'ai' : 'inspector'
  );

  const [sensors, setSensors] = useState<SensorState>(DEFAULT_SENSORS);
  const [selectedEventId, setSelectedEventId] = useState<string | null>('NET-105');
  const [customInspector, setCustomInspector] = useState<InspectorItem | null>(null);
  const [pinnedIds, setPinnedIds] = useState<string[]>(() =>
    typeof window !== 'undefined' ? loadPinnedIds() : []
  );
  const [toast, setToast] = useState<{ msg: string; undo?: () => void } | null>(null);
  const [swUpdateWorker, setSwUpdateWorker] = useState<ServiceWorker | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  useEffect(() => {
    const onSwUpdate = (e: Event) => {
      const worker = (e as CustomEvent<ServiceWorker>).detail;
      if (worker) setSwUpdateWorker(worker);
    };
    window.addEventListener('btw-sw-update', onSwUpdate);
    return () => window.removeEventListener('btw-sw-update', onSwUpdate);
  }, []);
  const pendingGRef = useRef<number>(0);

  const [solved, setSolved] = useState<Record<string, boolean>>(() =>
    typeof window !== 'undefined' ? loadMissionState().solved : {}
  );
  const [values, setValues] = useState<Record<string, string>>(() =>
    typeof window !== 'undefined' ? loadMissionState().values : {}
  );
  const [cases, setCases] = useState<CaseRecord[]>(() => {
    try {
      const raw = typeof window !== 'undefined' ? window.localStorage.getItem('btw_cases_v2') : null;
      if (raw) {
        const parsed = JSON.parse(raw) as CaseRecord[];
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      /* ignore */
    }
    return createInitialCases();
  });
  const [activeCaseId, setActiveCaseId] = useState<string>('INC-2026-0419');
  const [scenarios, setScenarios] = useState<TrainingScenario[]>(BUILT_IN_SCENARIOS);
  const [activeScenarioId, setActiveScenarioId] = useState<string>(BUILT_IN_SCENARIOS[0].id);
  const activeScenario = useMemo(
    () => scenarios.find((s) => s.id === activeScenarioId) ?? scenarios[0],
    [scenarios, activeScenarioId]
  );

  const [chefIncoming, setChefIncoming] = useState<{ value: string; hint?: string; nonce: number } | null>(null);
  const [aiIncoming, setAiIncoming] = useState<{ text: string; nonce: number } | null>(null);

  const solvedCount = MISSION_OBJECTIVES.filter((m) => solved[m.id]).length;
  const incidentResolved = solvedCount === MISSION_OBJECTIVES.length;
  const hasServer = isLocalServerLikely();

  const ribbonEvents = useMemo(
    () => buildRibbonEvents(sensors, incidentResolved),
    [sensors, incidentResolved]
  );

  const activeInspectorItem = useMemo<InspectorItem | null>(() => {
    if (customInspector) return customInspector;
    if (!selectedEventId) return null;
    const log = SIEM_LOGS.find((l) => l.id === selectedEventId);
    return log ? buildInspectorFromLog(log, sensors) : null;
  }, [customInspector, selectedEventId, sensors]);

  // Persist mission, pinned IDs, and cases
  useEffect(() => {
    try {
      window.localStorage.setItem(MISSION_KEY, JSON.stringify({ solved, values }));
    } catch {
      /* ignore */
    }
  }, [solved, values]);

  useEffect(() => {
    try {
      window.localStorage.setItem(PINNED_KEY, JSON.stringify(pinnedIds));
    } catch {
      /* ignore */
    }
  }, [pinnedIds]);

  useEffect(() => {
    try {
      window.localStorage.setItem('btw_cases_v2', JSON.stringify(cases));
    } catch {
      /* ignore */
    }
  }, [cases]);

  const showToast = useCallback((msg: string, undo?: () => void) => {
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    setToast({ msg, undo });
    toastTimerRef.current = window.setTimeout(() => setToast(null), 4200);
  }, []);

  const closeTour = useCallback(() => {
    setTourOpen(false);
    try {
      window.localStorage.setItem(TOUR_KEY, '1');
    } catch {
      /* ignore */
    }
  }, []);

  const closeLaunch = useCallback(() => {
    setLaunchOpen(false);
    try {
      window.sessionStorage.setItem(LAUNCH_KEY, '1');
    } catch {
      /* ignore */
    }
  }, []);

  // Close top-most overlay layer first (used by Esc and Back button)
  const closeTopLayer = useCallback((): boolean => {
    if (launchOpen) { closeLaunch(); return true; }
    if (paletteOpen) { setPaletteOpen(false); return true; }
    if (shortcutsOpen) { setShortcutsOpen(false); return true; }
    if (tourOpen) { closeTour(); return true; }
    if (moreOpen) { setMoreOpen(false); return true; }
    if (rightOpen && window.innerWidth < 1180) { setRightOpen(false); return true; }
    return false;
  }, [closeLaunch, closeTour, launchOpen, moreOpen, paletteOpen, rightOpen, shortcutsOpen, tourOpen]);

  // Sync hash routing (including browser Back)
  const skipHashRef = useRef<string | null>(null);
  useEffect(() => {
    const onHash = () => {
      if (skipHashRef.current && window.location.hash === skipHashRef.current) {
        skipHashRef.current = null;
        return;
      }
      const parsed = parseHashRoute(window.location.hash);
      withViewTransition(() => {
        setIsStyleguide(parsed.isStyleguide);
        if (parsed.openAiPanel) {
          setRightTab('ai');
          setRightOpen(true);
          return;
        }
        setArea(parsed.area);
        setView(parsed.view);
      });
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigateView = useCallback((nextView: ViewId) => {
    if (nextView === 'ai') {
      setRightTab('ai');
      setRightOpen(true);
      return;
    }
    const nextArea = VIEW_TO_AREA[nextView];
    withViewTransition(() => {
      setIsStyleguide(false);
      setArea(nextArea);
      setView(nextView);
    });
    const nextHash = formatHashForView(nextView);
    if (window.location.hash !== nextHash) {
      skipHashRef.current = nextHash;
      window.location.hash = nextHash;
    }
  }, []);

  const selectArea = useCallback((nextArea: AreaId) => {
    const def = getAreaDef(nextArea);
    navigateView(def.defaultView);
  }, [navigateView]);

  const handleSelectRibbonEvent = useCallback((ev: RibbonEvent) => {
    setCustomInspector(null);
    setSelectedEventId(ev.id);
    setRightTab('inspector');
    setRightOpen(true);
  }, []);

  const handleInspectLogId = useCallback((logId: string) => {
    setCustomInspector(null);
    setSelectedEventId(logId);
    setRightTab('inspector');
    setRightOpen(true);
  }, []);

  const handleInspectCustomIoc = useCallback((item: InspectorItem) => {
    setCustomInspector(item);
    setRightTab('inspector');
    setRightOpen(true);
  }, []);

  const handleToggleSensor = useCallback((key: SensorKey) => {
    setSensors((prev) => ({ ...prev, [key]: !prev[key] }));
  }, []);

  const handlePinGenericEvidence = useCallback(
    async (label: string, kind: string, value: string, mitre?: string) => {
      const targetId = cases.some((c) => c.id === activeCaseId) ? activeCaseId : cases[0]?.id;
      if (!targetId) return;
      const digest = await sha256Hex(`${targetId}|${kind}|${value}`);
      const evId = `EV-${Date.now().toString().slice(-4)}`;
      const current = cases.find((c) => c.id === targetId);
      if (!current) return;
      const withEv: CaseRecord = {
        ...current,
        evidence: [
          ...current.evidence,
          { id: evId, label, kind, value, mitre, pinnedAt: new Date().toISOString(), sha256: digest },
        ],
      };
      const updated = await appendCustody(withEv, 'PIN_EVIDENCE', `Pinned ${label} (${evId})`);
      setCases((prev) => prev.map((c) => (c.id === targetId ? updated : c)));
      showToast(`Pinned to ${targetId}`);
    },
    [activeCaseId, cases, showToast]
  );

  const handleTogglePin = useCallback((item: InspectorItem) => {
    const wasPinned = pinnedIds.includes(item.id);
    setPinnedIds((prev) =>
      wasPinned ? prev.filter((id) => id !== item.id) : [...prev, item.id]
    );
    if (!wasPinned) {
      void handlePinGenericEvidence(item.title, item.kind, item.defangedValue ?? item.title, item.mitre);
    }
    showToast(
      wasPinned ? `Unpinned ${item.id}` : `Pinned ${item.id} to ${activeCaseId}`,
      () =>
        setPinnedIds((prev) =>
          wasPinned ? [...prev, item.id] : prev.filter((id) => id !== item.id)
        )
    );
  }, [activeCaseId, handlePinGenericEvidence, pinnedIds, showToast]);

  const handleSendToChef = useCallback((payload: string, hint?: string) => {
    setChefIncoming({ value: payload, hint, nonce: Date.now() });
    navigateView('dfir');
  }, [navigateView]);

  const handleSendToAi = useCallback((text: string) => {
    setAiIncoming({ text, nonce: Date.now() });
    setRightTab('ai');
    setRightOpen(true);
  }, []);

  const handleSubmitObjective = useCallback((id: string) => {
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
        msg: 'This box checks the built-in INC-2026-0419 training case (decode from SIEM/CyberChef/Ghidra). To triage your own URL or file, open Investigate → Universal Drop-Box.',
      };
    }
    return { ok: false, msg: 'Not quite — check the Hint or cross-reference SIEM / CyberChef.' };
  }, [values]);

  const handleResetMission = useCallback(() => {
    const prevSolved = solved;
    const prevValues = values;
    setSolved({});
    setValues({});
    try {
      window.localStorage.removeItem(MISSION_KEY);
    } catch {
      /* ignore */
    }
    showToast('Hunt Quiz reset', () => {
      setSolved(prevSolved);
      setValues(prevValues);
    });
  }, [showToast, solved, values]);

  // Global keyboard shortcuts (Ctrl/Cmd+K, j/k, Enter, Esc, ?, g <key>)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }

      if (e.key === 'Escape') {
        if (closeTopLayer()) e.preventDefault();
        return;
      }

      if (isTypingTarget(e.target) || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === '?') {
        e.preventDefault();
        setShortcutsOpen((v) => !v);
        return;
      }

      if (e.key === 'j' || e.key === 'k') {
        e.preventDefault();
        const idx = ribbonEvents.findIndex((r) => r.id === selectedEventId);
        const delta = e.key === 'j' ? 1 : -1;
        const nextIdx =
          idx === -1 ? 0 : Math.max(0, Math.min(ribbonEvents.length - 1, idx + delta));
        setCustomInspector(null);
        setSelectedEventId(ribbonEvents[nextIdx].id);
        return;
      }

      if (e.key === 'Enter' && !paletteOpen && !shortcutsOpen && !tourOpen && selectedEventId) {
        if (document.activeElement === document.body) {
          setRightTab('inspector');
          setRightOpen(true);
        }
        return;
      }

      if (e.key.toLowerCase() === 'g') {
        pendingGRef.current = Date.now();
        return;
      }

      if (Date.now() - pendingGRef.current < 900) {
        pendingGRef.current = 0;
        const map: Record<string, AreaId> = {
          h: 'home',
          b: 'brain',
          i: 'investigate',
          r: 'respond',
          a: 'harden',
          t: 'toolbox',
        };
        const target = map[e.key.toLowerCase()];
        if (target) {
          e.preventDefault();
          selectArea(target);
        }
      }
    };

    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [closeTopLayer, paletteOpen, ribbonEvents, selectArea, selectedEventId, shortcutsOpen, tourOpen]);

  if (isStyleguide) {
    return (
      <StyleguideView
        onExit={() => {
          window.location.hash = '#/home';
          setIsStyleguide(false);
        }}
      />
    );
  }

  const areaDef = getAreaDef(area);
  const activeSubTab = areaDef.subTabs.find((s) => s.id === view);

  return (
    <div className="v2-scope v2-shell">
      <ShellHeader
        incidentResolved={incidentResolved}
        ribbonEvents={ribbonEvents}
        selectedEventId={customInspector ? null : selectedEventId}
        solvedCount={solvedCount}
        rightOpen={rightOpen}
        theme={theme}
        onThemeChange={setTheme}
        onGoHome={() => selectArea('home')}
        onSelectEvent={handleSelectRibbonEvent}
        onOpenPalette={() => setPaletteOpen(true)}
        onToggleRight={() => setRightOpen((v) => !v)}
      />

      <div className="v2-body">
        <AppRail
          activeArea={area}
          collapsed={railCollapsed}
          moreOpen={moreOpen}
          theme={theme}
          solvedCount={solvedCount}
          onSelectArea={selectArea}
          onToggleCollapsed={() => setRailCollapsed((v) => !v)}
          onToggleMore={setMoreOpen}
          onOpenAi={() => { setRightTab('ai'); setRightOpen(true); }}
          onOpenMission={() => { setRightTab('mission'); setRightOpen(true); }}
          onOpenShortcuts={() => setShortcutsOpen(true)}
          onStartTour={() => { setTourStep(0); setTourOpen(true); }}
          onThemeChange={setTheme}
        />

        <div className="v2-main-wrap">
          {areaDef.subTabs.length > 1 && (
            <div className="v2-subnav">
              <SegmentedControl<ViewId>
                label={`${areaDef.label} sections`}
                value={view}
                onChange={navigateView}
                options={areaDef.subTabs.map((s) => ({
                  value: s.id,
                  label: s.shortLabel,
                }))}
              />
              {activeSubTab?.needsServer && !hasServer && (
                <Badge tone="warn">Needs local server for live API</Badge>
              )}
            </div>
          )}

          <main className="v2-main">
            {view === 'overview' && (
              <HomeViewV2
                ribbonEvents={ribbonEvents}
                selectedEventId={customInspector ? null : selectedEventId}
                sensors={sensors}
                solvedCount={solvedCount}
                pinnedCount={pinnedIds.length}
                incidentResolved={incidentResolved}
                onToggleSensor={handleToggleSensor}
                onSelectEvent={handleSelectRibbonEvent}
                onContinue={() => navigateView('siem')}
                onOpenArea={selectArea}
                onOpenMission={() => { setRightTab('mission'); setRightOpen(true); }}
                onStartTour={() => { setTourStep(0); setTourOpen(true); }}
              />
            )}

            {view !== 'overview' && (
              <div className="v2-legacy-host">
                {view === 'brain' && (
                  <BrainViewV2
                    onSendToAi={handleSendToAi}
                    onInspectEventId={handleInspectLogId}
                  />
                )}
                {view === 'killchain' && <KillChainView onNavigate={navigateView} />}
                {view === 'siem' && (
                  <SiemConsoleView
                    onSendToChef={handleSendToChef}
                    onInspectEventId={handleInspectLogId}
                  />
                )}
                {view === 'dfir' && <DfirLabView incomingPayload={chefIncoming} />}
                {view === 'detection' && (
                  <DetectionStudioView
                    events={activeScenario.events}
                    scenarioTitle={activeScenario.title}
                    onPinEvidence={(l, k, v, m) => void handlePinGenericEvidence(l, k, v, m)}
                    onInspectEventId={handleInspectLogId}
                  />
                )}
                {view === 'hunt' && <ThreatHuntView />}
                {view === 'cases' && (
                  <CasesWorkspaceView
                    cases={cases}
                    activeCaseId={activeCaseId}
                    onSelectCase={setActiveCaseId}
                    onCreateCase={(title) => {
                      const id = `CASE-${new Date().getFullYear()}-${String(cases.length + 1).padStart(3, '0')}`;
                      const now = new Date().toISOString();
                      const created: CaseRecord = {
                        id,
                        title,
                        severity: 'MEDIUM',
                        status: 'OPEN',
                        createdAt: now,
                        updatedAt: now,
                        notes: '',
                        evidence: [],
                        custody: [{ id: 'COC-001', ts: now, action: 'CASE_CREATED', detail: `Created ${title}`, prevHash: 'GENESIS', entryHash: id }],
                      };
                      setCases((prev) => [created, ...prev]);
                      setActiveCaseId(id);
                      showToast(`Created case ${id}`);
                    }}
                    onUpdateNotes={(id, notes) =>
                      setCases((prev) => prev.map((c) => (c.id === id ? { ...c, notes, updatedAt: new Date().toISOString() } : c)))
                    }
                    onRemoveEvidence={(caseId, evId) =>
                      setCases((prev) =>
                        prev.map((c) => (c.id === caseId ? { ...c, evidence: c.evidence.filter((e) => e.id !== evId) } : c))
                      )
                    }
                    onImportCases={(incoming) => {
                      setCases((prev) => {
                        const map = new Map(prev.map((c) => [c.id, c]));
                        for (const inc of incoming) map.set(inc.id, inc);
                        return Array.from(map.values());
                      });
                      if (incoming[0]) setActiveCaseId(incoming[0].id);
                    }}
                  />
                )}
                {view === 'scenarios' && (
                  <ScenariosTrainingView
                    scenarios={scenarios}
                    activeScenarioId={activeScenarioId}
                    onSelectScenario={setActiveScenarioId}
                    onImportScenario={(sc) =>
                      setScenarios((prev) => (prev.some((x) => x.id === sc.id) ? prev.map((x) => (x.id === sc.id ? sc : x)) : [...prev, sc]))
                    }
                  />
                )}
                {view === 'deception' && <DeceptionLabView />}
                {view === 'warroom' && <WarRoomView />}
                {view === 'purple' && <PurpleBreachView />}
                {view === 'pentest' && <PentestWorkspaceView />}
                {view === 'osint' && <OsintHubView />}
                {view === 'asm' && <SupplyChainAsmView />}
                {view === 'triage' && <UniversalTriageView />}
                {view === 'utils' && <UtilitiesView />}
                {view === 'forensic' && (
                  <OfflineForensicLabView
                    onPinEvidence={(l, k, v, m) => void handlePinGenericEvidence(l, k, v, m)}
                  />
                )}
                {view === 'graph' && <ExposureGraphView />}
                {view === 'deck' && <CommandDeckView />}
                {view === 'arsenal' && <ArsenalView />}
              </div>
            )}
          </main>
        </div>

        <RightPanel
          open={rightOpen}
          tab={rightTab}
          onChangeTab={setRightTab}
          onClose={() => setRightOpen(false)}
          item={activeInspectorItem}
          pinnedIds={pinnedIds}
          onTogglePin={handleTogglePin}
          onSelectRelated={handleInspectLogId}
          onSendToChef={handleSendToChef}
          solved={solved}
          values={values}
          onChangeValue={(id, val) => setValues((p) => ({ ...p, [id]: val }))}
          onSubmitObjective={handleSubmitObjective}
          onResetMission={handleResetMission}
          aiPromptSeed={aiIncoming}
        />
      </div>

      <CommandPaletteV2
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onSelectArea={selectArea}
        onSelectView={navigateView}
        onInspectIoc={handleInspectCustomIoc}
        onInspectLogId={handleInspectLogId}
        onOpenAi={() => { setRightTab('ai'); setRightOpen(true); }}
        onOpenMission={() => { setRightTab('mission'); setRightOpen(true); }}
        onStartTour={() => { setTourStep(0); setTourOpen(true); }}
        onReplayLaunch={() => setLaunchOpen(true)}
        onOpenShortcuts={() => setShortcutsOpen(true)}
        onThemeChange={setTheme}
      />

      <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />

      <TourOverlay
        open={tourOpen && !launchOpen}
        step={tourStep}
        onStep={setTourStep}
        onClose={closeTour}
      />

      <LaunchSequence
        active={launchOpen}
        events={ribbonEvents}
        onDone={closeLaunch}
      />

      {swUpdateWorker && !toast && (
        <div className="v2-toast" role="status" aria-live="polite">
          <span>New version available</span>
          <div style={{ display: 'flex', gap: 6 }}>
            <Button
              variant="defender"
              onClick={() => {
                swUpdateWorker.postMessage({ type: 'SKIP_WAITING' });
                setSwUpdateWorker(null);
              }}
            >
              Reload
            </Button>
            <Button onClick={() => setSwUpdateWorker(null)}>Later</Button>
          </div>
        </div>
      )}

      {toast && (
        <div className="v2-toast" role="status" aria-live="polite">
          <span>{toast.msg}</span>
          {toast.undo && (
            <Button
              variant="defender"
              onClick={() => {
                toast.undo?.();
                setToast(null);
              }}
            >
              Undo
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

export default App;
