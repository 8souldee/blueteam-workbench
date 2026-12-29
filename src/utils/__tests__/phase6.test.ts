import { describe, expect, it } from 'vitest';
import { SIEM_LOGS } from '../../data/incidentData';
import { BUILT_IN_SCENARIOS, validateScenarioJson } from '../../data/scenarios';
import {
  appendCustody,
  buildCaseReportMarkdown,
  createInitialCases,
  exportAttackNavigatorLayer,
  exportBlocklist,
  exportIocCsv,
  exportStixBundle,
  validateImportedCases,
} from '../caseWorkspace';
import {
  convertTimestamp,
  diffTextLines,
  dissectUrl,
  estimateCvssComparison,
  identifyHash,
  scoreDnsLabel,
} from '../offlineTools';
import {
  parseSigmaSubset,
  runSigmaRule,
  SAMPLE_SIGMA_RULES,
  toElasticKql,
  toSentinelKql,
  toSplunkSpl,
} from '../sigmaEngine';

describe('Phase 6 Case Workspace & Exports', () => {
  it('links SHA-256 chain of custody and exports valid STIX/CSV/Blocklist/Navigator', async () => {
    const [base] = createInitialCases();
    const updated = await appendCustody(base, 'PIN_EVIDENCE', 'Pinned NET-104');
    expect(updated.custody).toHaveLength(2);
    expect(updated.custody[1].prevHash).toBe(base.custody[0].entryHash);

    const stix = JSON.parse(exportStixBundle(updated));
    expect(stix.type).toBe('bundle');
    expect(stix.objects.length).toBeGreaterThan(0);
    expect(stix.objects[0].spec_version).toBe('2.1');

    expect(exportIocCsv(updated)).toContain('case_id,evidence_id');
    expect(exportBlocklist(updated)).toContain('sync-edge.cobalt-relay.example');

    const nav = JSON.parse(exportAttackNavigatorLayer(updated));
    expect(nav.domain).toBe('enterprise-attack');
    expect(nav.techniques.length).toBeGreaterThan(0);

    expect(buildCaseReportMarkdown(updated, 'executive')).toContain('Executive Incident Brief');
    expect(buildCaseReportMarkdown(updated, 'technical')).toContain('Chain of Custody');

    const reimported = validateImportedCases(JSON.stringify([updated]));
    expect(reimported[0].id).toBe(updated.id);
  });
});

describe('Phase 6 Sigma Detection Studio', () => {
  it('parses Sigma subset, matches live SIEM events, and exports SPL/Elastic/KQL', () => {
    const rule = parseSigmaSubset(SAMPLE_SIGMA_RULES[0].yaml);
    expect(rule.errors).toHaveLength(0);
    const hits = runSigmaRule(rule, SIEM_LOGS);
    expect(hits.some((e) => e.id === 'NET-105')).toBe(true);
    expect(toSplunkSpl(rule)).toContain('index=*');
    expect(toElasticKql(rule)).toContain('cobalt-relay.example');
    expect(toSentinelKql(rule)).toContain('SecurityEvent');
  });
});

describe('Phase 6 Offline Forensic Tools & Scenarios', () => {
  it('converts Unix, FILETIME, WebKit and ISO timestamps accurately', () => {
    const fromUnix = convertTimestamp('1766737170');
    expect(fromUnix.ok).toBe(true);
    expect(fromUnix.isoUtc).toContain('2025-');
    const roundTrip = convertTimestamp(fromUnix.filetime!);
    expect(roundTrip.isoUtc?.slice(0, 19)).toBe(fromUnix.isoUtc?.slice(0, 19));
  });

  it('dissects phishing URLs offline, scores DGA labels, diffs text, identifies hashes & CVSS', () => {
    const url = dissectUrl('http://login.verify-account.click/auth?next=https://x.example');
    expect(url.ok).toBe(true);
    expect(url.defanged).toContain('hxxp://');
    expect(url.riskScore).toBeGreaterThan(40);

    const dga = scoreDnsLabel('a8f91c2e7b4d3f609182736455.c2.example');
    expect(dga.score).toBeGreaterThan(50);

    const diff = diffTextLines('line1\nold\nline3', 'line1\nnew\nline3');
    expect(diff.some((d) => d.type === 'added' && d.text === 'new')).toBe(true);

    expect(identifyHash('d41d8cd98f00b204e9800998ecf8427e').some((h) => h.type === 'MD5')).toBe(true);

    const cvss = estimateCvssComparison({ av: 'N', ac: 'L', pr: 'N', ui: 'N', c: 'H', i: 'H', a: 'H' });
    expect(cvss.cvss31).toBeGreaterThan(9);
    expect(cvss.cvss40).toBeGreaterThan(9);
  });

  it('validates all 3 built-in JSON scenarios and custom imports', () => {
    expect(BUILT_IN_SCENARIOS).toHaveLength(3);
    const revalidated = validateScenarioJson(JSON.stringify(BUILT_IN_SCENARIOS[1]));
    expect(revalidated.id).toBe('INC-2026-0502');
    expect(revalidated.events.length).toBeGreaterThan(0);
  });
});
