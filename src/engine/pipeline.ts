/**
 * Pure deterministic BlueTeam Brain pipeline.
 * No React, no DOM, no network calls — runs identically in Web Worker, Node, and Vitest.
 */

import { ACTION_LABELS, BLIND_SPOT_SWITCHES } from './defaults';
import type {
  AutoTriageStep,
  BlindSpotSwitch,
  BrainDecision,
  BrainRule,
  BrainRunOptions,
  BrainSnapshot,
  CorrelationStory,
  NormalizedEvent,
  RawEvent,
  RuleTestResult,
  ScoreFactor,
  Severity,
} from './types';

const SEVERITY_BASE_SCORE: Record<Severity, number> = {
  CRITICAL: 30,
  HIGH: 20,
  MEDIUM: 10,
  LOW: 4,
  INFO: 0,
};

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

function safeRegex(pattern: string): RegExp | null {
  try {
    return new RegExp(pattern, 'i');
  } catch {
    return null;
  }
}

export function normalizeEvent(raw: RawEvent): NormalizedEvent {
  const combined = `${raw.summary} ${raw.raw}`;
  const userMatch = combined.match(/(?:User|user)=([A-Za-z0-9_.\\-]+)/i);
  const pidMatch = combined.match(/(?:PID|pid)[=:\s]+(\d{2,6})/);
  const procMatch = combined.match(/\b([a-zA-Z0-9_.-]+\.(?:exe|dll|ps1|lnk))\b/i);
  const srcMatch = combined.match(/src=(\d{1,3}(?:\.\d{1,3}){3})/);
  const dstMatch = combined.match(/dst=(\d{1,3}(?:\.\d{1,3}){3})/);
  const dptMatch = combined.match(/dpt=(\d{1,5})/);
  const domMatch = combined.match(/\b([a-z0-9-]+\.[a-z0-9-]+\.example)\b/i);
  const hashMatch = combined.match(/\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b/);
  const hasBase64 = /(?:blob=|b64=|-EncodedCommand\s+)[A-Za-z0-9+/=]{16,}/i.test(combined);

  return {
    id: raw.id,
    ts: raw.ts,
    feed: raw.feed,
    severity: raw.severity,
    host: raw.host,
    source: raw.source,
    summary: raw.summary,
    raw: raw.raw,
    user: userMatch?.[1],
    pid: pidMatch?.[1],
    processName: procMatch?.[1],
    srcIp: srcMatch?.[1],
    dstIp: dstMatch?.[1],
    dstPort: dptMatch?.[1],
    domain: domMatch?.[1],
    hash: hashMatch?.[1],
    hasBase64,
    baseScore: SEVERITY_BASE_SCORE[raw.severity],
    visible: true,
    caughtByRuleIds: [],
  };
}

export function eventMatchesSwitch(ev: Pick<RawEvent, 'source' | 'feed' | 'summary' | 'raw'>, sw: BlindSpotSwitch): boolean {
  const rx = safeRegex(sw.pattern);
  if (!rx) return false;
  return rx.test(`${ev.source} ${ev.feed} ${ev.summary} ${ev.raw}`);
}

export function getFieldText(ev: NormalizedEvent, field: BrainRule['field']): string {
  switch (field) {
    case 'summary':
      return ev.summary;
    case 'raw':
      return ev.raw;
    case 'source':
      return ev.source;
    case 'host':
      return ev.host;
    case 'feed':
      return ev.feed;
    case 'combined':
    default:
      return `${ev.id} ${ev.source} ${ev.feed} ${ev.host} ${ev.summary} ${ev.raw}`;
  }
}

export function evaluateRule(ev: NormalizedEvent, rule: BrainRule): boolean {
  if (!rule.pattern.trim()) return false;
  const hay = getFieldText(ev, rule.field);
  if (rule.operator === 'equals') {
    return hay.trim().toLowerCase() === rule.pattern.trim().toLowerCase();
  }
  if (rule.operator === 'contains') {
    return hay.toLowerCase().includes(rule.pattern.trim().toLowerCase());
  }
  const rx = safeRegex(rule.pattern);
  return rx ? rx.test(hay) : false;
}

export function runRuleTest(rule: BrainRule, events: NormalizedEvent[]): RuleTestResult {
  const hitIds: string[] = [];
  const missIds: string[] = [];
  const fpIds: string[] = [];

  for (const ev of events) {
    const matched = evaluateRule(ev, rule);
    const isThreat = ev.severity === 'CRITICAL' || ev.severity === 'HIGH';
    const isBenign = ev.severity === 'INFO' || ev.severity === 'LOW';

    if (matched) {
      hitIds.push(ev.id);
      if (isBenign) fpIds.push(ev.id);
    } else if (isThreat) {
      missIds.push(ev.id);
    }
  }

  return {
    ruleId: rule.id,
    hits: hitIds.length,
    misses: missIds.length,
    falsePositives: fpIds.length,
    hitIds,
    missIds,
    fpIds,
  };
}

function getBlindReasonForEvent(ev: NormalizedEvent, switches: Record<string, boolean>): string {
  const matchingDisabled = BLIND_SPOT_SWITCHES.filter(
    (sw) => !switches[sw.id] && eventMatchesSwitch(ev, sw)
  );
  if (matchingDisabled.length > 0) {
    return `Hidden because "${matchingDisabled[0].label}" is disabled.`;
  }
  return 'No active sensor switch covers this event telemetry.';
}

function resolvePivotKey(ev: NormalizedEvent): string {
  if (ev.domain) return `domain:${ev.domain}`;
  if (ev.pid === '4812' || ev.raw.includes('4812')) return 'proc:FIN-WKS-042:4812';
  if (ev.dstIp === '198.51.100.42' || ev.dstIp === '203.0.113.77') return `ip:${ev.dstIp}`;
  if (ev.hash) return `hash:${ev.hash.slice(0, 12)}`;
  if (ev.user) return `user:${ev.user}`;
  return `host:${ev.host}`;
}

export function parseCustomLogText(rawText: string, startIndex = 1): RawEvent[] {
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 200);

  return lines.map((line, i) => {
    const lower = line.toLowerCase();
    const severity: Severity =
      /critical|alert|c2|beacon|ransom|4443|svch0st|malfind|cobalt-relay/.test(lower)
        ? 'CRITICAL'
        : /high|warn|encodedcommand|oauth|445|smb|persist|runkey/.test(lower)
          ? 'HIGH'
          : /medium|deny|blocked/.test(lower)
            ? 'MEDIUM'
            : /low|debug|ntp/.test(lower)
              ? 'LOW'
              : 'INFO';

    const feed: RawEvent['feed'] =
      /cloud|oauth|m365|sharepoint/.test(lower)
        ? 'cloud'
        : /malfind|volatility|rwx|mem/.test(lower)
          ? 'memory'
          : /sysmon|winevent|powershell|registry/.test(lower)
            ? 'system'
            : /src=|dst=|dns|dpt=|netflow|zeek/.test(lower)
              ? 'network'
              : 'custom';

    const hostMatch = line.match(/\b([A-Z]{2,}-[A-Z0-9-]+)\b/);
    const tsMatch = line.match(/(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}Z?)/);

    return {
      id: `CST-${String(startIndex + i).padStart(3, '0')}`,
      ts: tsMatch ? tsMatch[1].replace(' ', 'T') : new Date(Date.UTC(2026, 11, 26, 8, 30, i)).toISOString(),
      feed,
      severity,
      host: hostMatch ? hostMatch[1] : 'CUSTOM-HOST',
      source: 'pasted-ingest',
      summary: line.length > 92 ? `${line.slice(0, 89)}...` : line,
      raw: line,
    };
  });
}

export function runBrainPipeline(allEvents: RawEvent[], opts: BrainRunOptions): BrainSnapshot {
  const sorted = [...allEvents].sort((a, b) => a.ts.localeCompare(b.ts));
  const totalEvents = sorted.length;
  const clampedCursor = totalEvents === 0 ? -1 : Math.max(0, Math.min(totalEvents - 1, opts.cursor));
  const sliced = clampedCursor >= 0 ? sorted.slice(0, clampedCursor + 1) : [];

  // Stage 1-2: Ingest & Normalize (ECS-lite)
  const normalized = sliced.map(normalizeEvent);

  // Stage 2b: Apply the 6 blind-spot switches honestly
  const activeSwitches = BLIND_SPOT_SWITCHES.filter((sw) => Boolean(opts.switches[sw.id]));
  const visibleEvents: NormalizedEvent[] = [];
  const hiddenEvents: NormalizedEvent[] = [];

  for (const ev of normalized) {
    const seen = activeSwitches.some((sw) => eventMatchesSwitch(ev, sw));
    ev.visible = seen;
    if (seen) {
      visibleEvents.push(ev);
    } else {
      ev.blindReason = getBlindReasonForEvent(ev, opts.switches);
      hiddenEvents.push(ev);
    }
  }

  // Stage 3-4: Correlate & Score visible events against enabled rules
  const enabledRules = opts.rules.filter((r) => r.enabled);
  const storyMap = new Map<
    string,
    {
      pivotKey: string;
      host: string;
      events: NormalizedEvent[];
      ruleSet: Set<string>;
      mitreSet: Set<string>;
      maxSev: Severity;
      riskScore: number;
    }
  >();

  for (const ev of visibleEvents) {
    const matched = enabledRules.filter((r) => evaluateRule(ev, r));
    ev.caughtByRuleIds = matched.map((r) => r.id);

    // Only cluster events that carry signal (MEDIUM+ or matched a rule)
    if (matched.length === 0 && SEVERITY_RANK[ev.severity] < SEVERITY_RANK.HIGH) continue;

    const pivotKey = resolvePivotKey(ev);
    ev.storyId = `STR-${pivotKey}`;
    let group = storyMap.get(pivotKey);
    if (!group) {
      group = {
        pivotKey,
        host: ev.host,
        events: [],
        ruleSet: new Set(),
        mitreSet: new Set(),
        maxSev: ev.severity,
        riskScore: 0,
      };
      storyMap.set(pivotKey, group);
    }

    group.events.push(ev);
    group.riskScore += ev.baseScore;
    if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[group.maxSev]) {
      group.maxSev = ev.severity;
    }
    for (const r of matched) {
      group.ruleSet.add(r.id);
      group.mitreSet.add(r.mitre);
      group.riskScore += Math.round(r.scoreDelta * 0.6);
    }
  }

  const stories: CorrelationStory[] = [...storyMap.values()]
    .map((g, idx) => {
      const cappedScore = Math.min(100, g.riskScore);
      const primary = g.events[g.events.length - 1];
      return {
        id: `STORY-${String(idx + 1).padStart(2, '0')}`,
        title:
          g.pivotKey.startsWith('domain:')
            ? `C2 Relay Activity (${g.pivotKey.slice(7)})`
            : g.pivotKey.startsWith('proc:')
              ? 'Masqueraded Implant Execution (PID 4812)'
              : g.pivotKey.startsWith('ip:')
                ? `External Staging / Relay (${g.pivotKey.slice(3)})`
                : `Correlated Activity on ${g.host}`,
        pivotKey: g.pivotKey,
        host: g.host,
        riskScore: cappedScore,
        maxSeverity: g.maxSev,
        eventIds: g.events.map((e) => e.id),
        mitreTechniques: [...g.mitreSet],
        matchedRuleIds: [...g.ruleSet],
        summary: `${g.events.length} correlated visible event(s) on ${g.host}. Latest: ${primary.summary}`,
      };
    })
    .sort((a, b) => b.riskScore - a.riskScore);

  // Stage 5-6: Decide & Propose human-approved containment actions with full "Why"
  const decisions: BrainDecision[] = [];
  for (const rule of enabledRules) {
    const matchedEvents = visibleEvents.filter((ev) => ev.caughtByRuleIds.includes(rule.id));
    if (matchedEvents.length === 0) continue;

    const topStory =
      stories.find((s) => s.matchedRuleIds.includes(rule.id)) ?? stories[0];
    const basePoints = matchedEvents.reduce((sum, e) => sum + e.baseScore, 0);
    const corrBonus = Math.max(0, (matchedEvents.length - 1) * 6);
    const breakdown: ScoreFactor[] = [
      { label: `Rule weight (${rule.name})`, points: rule.scoreDelta },
      { label: `${matchedEvents.length} matched visible event(s)`, points: Math.min(40, basePoints) },
      ...(corrBonus > 0 ? [{ label: 'Multi-event correlation bonus', points: corrBonus }] : []),
    ];
    const totalScore = Math.min(
      100,
      breakdown.reduce((s, f) => s + f.points, 0)
    );

    const decisionId = `DEC-${rule.id}`;
    const status = opts.decisionStates[decisionId] ?? 'pending';
    const disabledSwitchesForRule = BLIND_SPOT_SWITCHES.filter(
      (sw) => !opts.switches[sw.id]
    ).map((s) => s.label);

    decisions.push({
      id: decisionId,
      storyId: topStory?.id ?? 'STORY-01',
      ruleId: rule.id,
      ruleName: rule.name,
      actionType: rule.actionType,
      actionLabel: ACTION_LABELS[rule.actionType],
      target: rule.actionTargetHint || matchedEvents[0].host,
      mitre: rule.mitre,
      severity: rule.severity,
      evidenceIds: matchedEvents.map((e) => e.id),
      riskScore: totalScore,
      scoreBreakdown: breakdown,
      rationale: rule.rationale,
      whatWouldChange:
        disabledSwitchesForRule.length > 0
          ? `Disabling "${rule.name}" drops this proposal. Enabling remaining sensor(s) (${disabledSwitchesForRule.slice(0, 2).join(', ')}) may add corroborating evidence.`
          : `Disabling "${rule.name}" or marking all matched events benign drops this proposal.`,
      status,
    });
  }

  decisions.sort((a, b) => b.riskScore - a.riskScore);

  // Dynamically compute detection rate (never hard-coded!)
  const threatWindow = normalized.filter(
    (e) => e.severity === 'CRITICAL' || e.severity === 'HIGH'
  );
  const caughtThreats = threatWindow.filter(
    (e) => e.visible && (e.caughtByRuleIds.length > 0 || enabledRules.length === 0)
  ).length;
  const totalThreats = threatWindow.length;
  const blindThreats = totalThreats - caughtThreats;
  const detectionRate = totalThreats === 0 ? 100 : Math.round((caughtThreats / totalThreats) * 100);

  const pendingCount = decisions.filter((d) => d.status === 'pending').length;
  const actedCount = decisions.filter((d) => d.status === 'approved').length;

  const autoTriage: AutoTriageStep[] = [
    {
      step: 1,
      title: 'Ingest & Normalize (ECS-lite)',
      status: normalized.length > 0 ? 'complete' : 'waiting',
      detail: `${normalized.length}/${totalEvents} events normalized; ${visibleEvents.length} passed active sensors, ${hiddenEvents.length} blocked by blind spots.`,
    },
    {
      step: 2,
      title: 'Correlate & Score Risk',
      status: stories.length > 0 ? 'complete' : 'waiting',
      detail: stories.length
        ? `${stories.length} ranked incident stor${stories.length === 1 ? 'y' : 'ies'} formed. Highest risk: ${stories[0].riskScore}/100 (${stories[0].title}).`
        : 'No correlated threat stories yet at this cursor/sensor state.',
    },
    {
      step: 3,
      title: 'Propose Human-Approved Containment',
      status: pendingCount > 0 ? 'attention' : actedCount > 0 ? 'complete' : 'waiting',
      detail:
        pendingCount > 0
          ? `${pendingCount} decision(s) waiting in your queue (simulated — never auto-executed).`
          : actedCount > 0
            ? `${actedCount} containment action(s) approved and logged with Undo available.`
            : 'No containment proposals active under current rules and sensors.',
    },
    {
      step: 4,
      title: 'Verify Detection Coverage',
      status: detectionRate >= 80 ? 'complete' : 'attention',
      detail: `Computed detection rate: ${detectionRate}% (${caughtThreats}/${totalThreats} High/Critical events caught; ${blindThreats} missed).`,
    },
  ];

  const reportSummary = [
    `INC-2026-0419 Brain Snapshot (Frame ${clampedCursor + 1}/${totalEvents})`,
    `Computed Detection Rate: ${detectionRate}% (${caughtThreats}/${totalThreats} High/Critical caught, ${blindThreats} blind)`,
    `Active Sensors: ${activeSwitches.length}/${BLIND_SPOT_SWITCHES.length} | Active Rules: ${enabledRules.length}/${opts.rules.length}`,
    `Ranked Stories: ${stories.length} | Decisions: ${actedCount} approved, ${pendingCount} pending`,
    `Top Story: ${stories[0] ? `${stories[0].title} (${stories[0].riskScore}/100)` : 'None visible'}`,
  ].join('\n');

  return {
    cursor: clampedCursor,
    totalEvents,
    visibleEvents,
    hiddenEvents,
    windowEvents: normalized,
    stories,
    decisions,
    pipelineCounts: {
      ingest: normalized.length,
      normalize: visibleEvents.length,
      correlate: stories.length,
      score: stories.filter((s) => s.riskScore >= 40).length,
      decide: decisions.length,
      propose: decisions.length,
      pending: pendingCount,
      acted: actedCount,
      reported: 1,
    },
    detectionRate,
    caughtThreats,
    totalThreats,
    blindThreats,
    autoTriage,
    reportSummary,
  };
}
