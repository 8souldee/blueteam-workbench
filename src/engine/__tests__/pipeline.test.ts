import { describe, expect, it } from 'vitest';
import { SIEM_LOGS } from '../../data/incidentData';
import { BLIND_SPOT_SWITCHES, DEFAULT_BRAIN_RULES, DEFAULT_SWITCH_STATE } from '../defaults';
import {
  normalizeEvent,
  parseCustomLogText,
  runBrainPipeline,
  runRuleTest,
} from '../pipeline';

describe('BlueTeam Brain Engine (deterministic pipeline)', () => {
  it('normalizes raw SIEM events into ECS-lite entities', () => {
    const net105 = SIEM_LOGS.find((l) => l.id === 'NET-105')!;
    const norm = normalizeEvent(net105);
    expect(norm.srcIp).toBe('10.14.22.105');
    expect(norm.dstIp).toBe('198.51.100.42');
    expect(norm.dstPort).toBe('4443');
    expect(norm.baseScore).toBe(30);

    const sys202 = SIEM_LOGS.find((l) => l.id === 'SYS-202')!;
    const normPs = normalizeEvent(sys202);
    expect(normPs.pid).toBe('3904');
    expect(normPs.hasBase64).toBe(true);
    expect(normPs.user).toContain('m.patel');
  });

  it('computes detection rate dynamically from the 6 blind-spot switches', () => {
    const allOff = Object.fromEntries(BLIND_SPOT_SWITCHES.map((s) => [s.id, false]));
    const allOn = Object.fromEntries(BLIND_SPOT_SWITCHES.map((s) => [s.id, true]));

    const darkSnap = runBrainPipeline(SIEM_LOGS, {
      cursor: SIEM_LOGS.length - 1,
      switches: allOff,
      rules: DEFAULT_BRAIN_RULES,
      decisionStates: {},
    });
    expect(darkSnap.visibleEvents.length).toBe(0);
    expect(darkSnap.detectionRate).toBe(0);
    expect(darkSnap.decisions.length).toBe(0);

    const fullSnap = runBrainPipeline(SIEM_LOGS, {
      cursor: SIEM_LOGS.length - 1,
      switches: allOn,
      rules: DEFAULT_BRAIN_RULES,
      decisionStates: {},
    });
    expect(fullSnap.visibleEvents.length).toBeGreaterThan(0);
    expect(fullSnap.detectionRate).toBeGreaterThan(darkSnap.detectionRate);
    expect(fullSnap.stories.length).toBeGreaterThan(0);
    expect(fullSnap.decisions.length).toBeGreaterThan(0);
  });

  it('keeps partial coverage strictly between 0% and 100% with default switches', () => {
    const snap = runBrainPipeline(SIEM_LOGS, {
      cursor: SIEM_LOGS.length - 1,
      switches: DEFAULT_SWITCH_STATE,
      rules: DEFAULT_BRAIN_RULES,
      decisionStates: {},
    });
    expect(snap.detectionRate).toBeGreaterThan(0);
    expect(snap.detectionRate).toBeLessThan(100);
    expect(snap.caughtThreats + snap.blindThreats).toBe(snap.totalThreats);
  });

  it('produces Explainable Why breakdowns and tracks human approval + undo states', () => {
    const allOn = Object.fromEntries(BLIND_SPOT_SWITCHES.map((s) => [s.id, true]));
    const initial = runBrainPipeline(SIEM_LOGS, {
      cursor: SIEM_LOGS.length - 1,
      switches: allOn,
      rules: DEFAULT_BRAIN_RULES,
      decisionStates: {},
    });
    const first = initial.decisions[0];
    expect(first).toBeDefined();
    expect(first.evidenceIds.length).toBeGreaterThan(0);
    expect(first.scoreBreakdown.length).toBeGreaterThan(0);
    expect(first.mitre.length).toBeGreaterThan(0);
    expect(first.whatWouldChange.length).toBeGreaterThan(0);
    expect(first.status).toBe('pending');

    const approved = runBrainPipeline(SIEM_LOGS, {
      cursor: SIEM_LOGS.length - 1,
      switches: allOn,
      rules: DEFAULT_BRAIN_RULES,
      decisionStates: { [first.id]: 'approved' },
    });
    expect(approved.pipelineCounts.acted).toBe(1);
    expect(approved.decisions.find((d) => d.id === first.id)?.status).toBe('approved');
  });

  it('evaluates When/Then rules and reports hits, misses, and false positives', () => {
    const events = SIEM_LOGS.map(normalizeEvent);
    const c2Rule = DEFAULT_BRAIN_RULES.find((r) => r.id === 'rule-c2-4443')!;
    const res = runRuleTest(c2Rule, events);
    expect(res.hits).toBeGreaterThan(0);
    expect(res.hitIds).toContain('NET-105');
    expect(res.falsePositives).toBe(0);

    // Deliberately noisy rule should report false positives on INFO/LOW logs
    const noisyRule = { ...c2Rule, id: 'noisy', pattern: 'allow|ntp|10.14.22.105', operator: 'regex' as const };
    const noisyRes = runRuleTest(noisyRule, events);
    expect(noisyRes.falsePositives).toBeGreaterThan(0);
  });

  it('parses custom pasted log lines safely into RawEvent[]', () => {
    const sample = `2026-12-26 09:01:02Z HOST-99 ALERT src=10.1.1.5 dst=198.51.100.42 dpt=4443 beacon\n2026-12-26 09:01:05Z HOST-99 INFO routine ntp sync`;
    const parsed = parseCustomLogText(sample, 1);
    expect(parsed).toHaveLength(2);
    expect(parsed[0].severity).toBe('CRITICAL');
    expect(parsed[0].feed).toBe('network');
    expect(parsed[1].severity).toBe('LOW');
  });
});
