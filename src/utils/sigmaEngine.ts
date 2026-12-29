/**
 * Documented Sigma subset parser, live evaluator, and query exporters
 * (Splunk SPL, Elastic KQL, Microsoft Sentinel KQL). Pure TypeScript.
 */

import type { RawEvent } from '../engine/types';

export interface SigmaClause {
  field: string;
  op: 'equals' | 'contains' | 'startswith' | 'endswith';
  values: string[];
}

export interface ParsedSigmaRule {
  title: string;
  id: string;
  level: string;
  product: string;
  category: string;
  tags: string[];
  clauses: SigmaClause[];
  condition: 'all' | 'any';
  errors: string[];
}

export const SAMPLE_SIGMA_RULES: Array<{ name: string; yaml: string }> = [
  {
    name: 'Quasar-style C2 Beacon (4443)',
    yaml: `title: Quasar-style TLS 4443 C2 Beacon
id: btw-sigma-001
level: critical
logsource:
  category: network_connection
  product: firewall
tags:
  - attack.command_and_control
  - attack.t1071.001
detection:
  selection:
    raw|contains:
      - '4443'
      - 'cobalt-relay.example'
  condition: selection`,
  },
  {
    name: 'Encoded PowerShell Cradle',
    yaml: `title: Hidden Encoded PowerShell Download Cradle
id: btw-sigma-002
level: critical
logsource:
  category: process_creation
  product: windows
tags:
  - attack.execution
  - attack.t1059.001
detection:
  selection:
    summary|contains: 'PowerShell'
    raw|contains: 'EncodedCommand'
  condition: selection`,
  },
  {
    name: 'HKCU Run Key Persistence',
    yaml: `title: Suspicious HKCU Run Key Persistence
id: btw-sigma-003
level: high
logsource:
  category: registry_event
  product: windows
tags:
  - attack.persistence
  - attack.t1547.001
detection:
  selection:
    raw|contains: 'WinTelemetrySync'
  condition: selection`,
  },
];

function stripQuotes(s: string): string {
  const t = s.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1);
  }
  return t;
}

export function parseSigmaSubset(yaml: string): ParsedSigmaRule {
  const lines = yaml.replace(/\r\n/g, '\n').split('\n');
  const rule: ParsedSigmaRule = {
    title: 'Untitled Sigma Rule',
    id: 'sigma-local',
    level: 'medium',
    product: 'generic',
    category: 'logs',
    tags: [],
    clauses: [],
    condition: 'all',
    errors: [],
  };

  let section = '';
  let inSelection = false;
  let activeClause: SigmaClause | null = null;

  for (const rawLine of lines) {
    const line = rawLine.replace(/\s+$/, '');
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.search(/\S/);
    const trimmed = line.trim();

    if (indent === 0) {
      inSelection = false;
      activeClause = null;
      const m = trimmed.match(/^([a-zA-Z_]+):\s*(.*)$/);
      if (!m) continue;
      const [, key, val] = m;
      section = key;
      if (key === 'title' && val) rule.title = stripQuotes(val);
      if (key === 'id' && val) rule.id = stripQuotes(val);
      if (key === 'level' && val) rule.level = stripQuotes(val).toLowerCase();
      continue;
    }

    if (section === 'logsource') {
      const m = trimmed.match(/^(product|category):\s*(.+)$/);
      if (m) {
        if (m[1] === 'product') rule.product = stripQuotes(m[2]);
        if (m[1] === 'category') rule.category = stripQuotes(m[2]);
      }
      continue;
    }

    if (section === 'tags' && trimmed.startsWith('- ')) {
      rule.tags.push(stripQuotes(trimmed.slice(2)));
      continue;
    }

    if (section === 'detection') {
      if (trimmed.startsWith('selection:')) {
        inSelection = true;
        activeClause = null;
        continue;
      }
      if (trimmed.startsWith('condition:')) {
        inSelection = false;
        activeClause = null;
        const cond = trimmed.slice(10).trim().toLowerCase();
        rule.condition = cond.includes('any') || cond.includes(' or ') ? 'any' : 'all';
        continue;
      }
      if (inSelection) {
        if (trimmed.startsWith('- ') && activeClause) {
          activeClause.values.push(stripQuotes(trimmed.slice(2)));
          continue;
        }
        const fm = trimmed.match(/^([a-zA-Z0-9_|]+):\s*(.*)$/);
        if (fm) {
          const [fieldPart, opPart] = fm[1].split('|');
          const op: SigmaClause['op'] =
            opPart === 'startswith' || opPart === 'endswith' || opPart === 'contains'
              ? opPart
              : 'equals';
          const clause: SigmaClause = {
            field: fieldPart.toLowerCase(),
            op,
            values: fm[2].trim() ? [stripQuotes(fm[2])] : [],
          };
          rule.clauses.push(clause);
          activeClause = clause;
        }
      }
    }
  }

  if (rule.clauses.length === 0) {
    rule.errors.push('No detection.selection clauses found (use field|contains: value).');
  }
  return rule;
}

function getEventField(ev: RawEvent, field: string): string {
  switch (field) {
    case 'id':
      return ev.id;
    case 'host':
      return ev.host;
    case 'source':
      return ev.source;
    case 'feed':
      return ev.feed;
    case 'severity':
    case 'level':
      return ev.severity;
    case 'summary':
      return ev.summary;
    case 'raw':
      return ev.raw;
    default:
      return `${ev.id} ${ev.host} ${ev.source} ${ev.summary} ${ev.raw}`;
  }
}

export function runSigmaRule(rule: ParsedSigmaRule, events: RawEvent[]): RawEvent[] {
  if (rule.clauses.length === 0) return [];
  return events.filter((ev) => {
    const results = rule.clauses.map((clause) => {
      const hay = getEventField(ev, clause.field).toLowerCase();
      return clause.values.some((v) => {
        const needle = v.toLowerCase();
        if (clause.op === 'equals') return hay === needle;
        if (clause.op === 'startswith') return hay.startsWith(needle);
        if (clause.op === 'endswith') return hay.endsWith(needle);
        return hay.includes(needle);
      });
    });
    return rule.condition === 'any' ? results.some(Boolean) : results.every(Boolean);
  });
}

function escSpl(s: string): string {
  return s.replace(/"/g, '\\"');
}

export function toSplunkSpl(rule: ParsedSigmaRule): string {
  if (rule.clauses.length === 0) return '# Add a selection clause to export Splunk SPL';
  const joiner = rule.condition === 'any' ? ' OR ' : ' ';
  const parts = rule.clauses.map((c) => {
    const sub = c.values.map((v) => {
      const ev = escSpl(v);
      if (c.op === 'startswith') return `${c.field}="${ev}*"`;
      if (c.op === 'endswith') return `${c.field}="*${ev}"`;
      if (c.op === 'contains') return `${c.field}="*${ev}*"`;
      return `${c.field}="${ev}"`;
    });
    return sub.length > 1 ? `(${sub.join(' OR ')})` : sub[0];
  });
  return `index=* sourcetype="${rule.product}_${rule.category}" ${parts.join(joiner)}\n| table _time host source severity summary raw`;
}

export function toElasticKql(rule: ParsedSigmaRule): string {
  if (rule.clauses.length === 0) return '# Add a selection clause to export Elastic KQL';
  const joiner = rule.condition === 'any' ? ' OR ' : ' AND ';
  const parts = rule.clauses.map((c) => {
    const sub = c.values.map((v) => {
      const ev = escSpl(v);
      if (c.op === 'startswith') return `${c.field}: ${ev}*`;
      if (c.op === 'endswith') return `${c.field}: *${ev}`;
      if (c.op === 'contains') return `${c.field}: *${ev}*`;
      return `${c.field}: "${ev}"`;
    });
    return sub.length > 1 ? `(${sub.join(' OR ')})` : sub[0];
  });
  return parts.join(joiner);
}

export function toSentinelKql(rule: ParsedSigmaRule): string {
  if (rule.clauses.length === 0) return '// Add a selection clause to export Sentinel KQL';
  const joiner = rule.condition === 'any' ? '\n  or ' : '\n  and ';
  const parts = rule.clauses.map((c) => {
    const op =
      c.op === 'startswith'
        ? 'startswith'
        : c.op === 'endswith'
          ? 'endswith'
          : c.op === 'contains'
            ? 'contains'
            : '==';
    const sub = c.values.map((v) => `${c.field} ${op} "${escSpl(v)}"`);
    return sub.length > 1 ? `(${sub.join(' or ')})` : sub[0];
  });
  return `SecurityEvent\n| where ${parts.join(joiner)}\n| project TimeGenerated, Computer, EventID, Summary = summary, Raw = raw`;
}
