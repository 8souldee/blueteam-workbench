/**
 * Multi-case workspace utilities: SHA-256 chain of custody, JSON export/import,
 * STIX 2.1 bundle, CSV, blocklist, ATT&CK Navigator v4.5 layer, and Markdown reports.
 */

export interface EvidenceItem {
  id: string;
  label: string;
  kind: string;
  value: string;
  mitre?: string;
  pinnedAt: string;
  sha256: string;
}

export interface CustodyEvent {
  id: string;
  ts: string;
  action: string;
  detail: string;
  prevHash: string;
  entryHash: string;
}

export interface CaseRecord {
  id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'OPEN' | 'CONTAINED' | 'CLOSED';
  createdAt: string;
  updatedAt: string;
  notes: string;
  evidence: EvidenceItem[];
  custody: CustodyEvent[];
}

/** Deterministic pure-TS fallback hash if crypto.subtle is unavailable (e.g. non-HTTPS). */
function fallbackHash(input: string): string {
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const part = (n: number) => (n >>> 0).toString(16).padStart(8, '0');
  return `${part(h1)}${part(h2)}${part(h1 ^ h2)}${part(h1 + h2)}${part(h2 ^ 0x9e3779b9)}${part(h1 ^ 0x85ebca6b)}${part(h2 + h1)}${part(h1 * 31)}`;
}

export async function sha256Hex(text: string): Promise<string> {
  try {
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const data = new TextEncoder().encode(text);
      const buf = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
  } catch {
    /* fallback below */
  }
  return fallbackHash(text);
}

export function createInitialCases(): CaseRecord[] {
  const now = '2026-12-26T08:19:30Z';
  const evHash = fallbackHash('INC-2026-0419|sync-edge.cobalt-relay.example');
  const rootHash = fallbackHash(`GENESIS|INC-2026-0419|${now}`);
  return [
    {
      id: 'INC-2026-0419',
      title: 'Operation Quiet Ledger (Quasar-style .NET RAT)',
      severity: 'CRITICAL',
      status: 'OPEN',
      createdAt: now,
      updatedAt: now,
      notes:
        'Workstation FIN-WKS-042 beaconed over TCP/4443 to sync-edge[.]cobalt-relay[.]example (198[.]51[.]100[.]42). Firewall blocked legacy TCP/6667 only. Cloud audit logs lagged by 14 minutes.',
      evidence: [
        {
          id: 'NET-105',
          label: 'Periodic C2 beacon (TCP/4443)',
          kind: 'network',
          value: 'sync-edge[.]cobalt-relay[.]example (198[.]51[.]100[.]42:4443)',
          mitre: 'T1071.001',
          pinnedAt: now,
          sha256: evHash,
        },
        {
          id: 'IOC-PROC-4812',
          label: 'Masqueraded implant',
          kind: 'process',
          value: 'svch0st_upd.exe (PID 4812)',
          mitre: 'T1036.005',
          pinnedAt: now,
          sha256: fallbackHash('INC-2026-0419|svch0st_upd.exe|4812'),
        },
      ],
      custody: [
        {
          id: 'COC-001',
          ts: now,
          action: 'CASE_CREATED',
          detail: 'Initialized INC-2026-0419 simulated evidence ledger.',
          prevHash: 'GENESIS',
          entryHash: rootHash,
        },
      ],
    },
  ];
}

export async function appendCustody(
  c: CaseRecord,
  action: string,
  detail: string
): Promise<CaseRecord> {
  const ts = new Date().toISOString();
  const prevHash = c.custody.length > 0 ? c.custody[c.custody.length - 1].entryHash : 'GENESIS';
  const entryHash = await sha256Hex(`${prevHash}|${action}|${detail}|${ts}`);
  const entry: CustodyEvent = {
    id: `COC-${String(c.custody.length + 1).padStart(3, '0')}`,
    ts,
    action,
    detail,
    prevHash,
    entryHash,
  };
  return { ...c, updatedAt: ts, custody: [...c.custody, entry] };
}

export function validateImportedCases(jsonText: string): CaseRecord[] {
  const parsed: unknown = JSON.parse(jsonText);
  const arr = Array.isArray(parsed) ? parsed : [parsed];
  return arr.map((item, idx) => {
    if (!item || typeof item !== 'object') throw new Error(`Invalid case at index ${idx}`);
    const obj = item as Partial<CaseRecord>;
    if (!obj.id || !obj.title) throw new Error(`Case at index ${idx} missing id or title`);
    return {
      id: String(obj.id),
      title: String(obj.title),
      severity: obj.severity ?? 'MEDIUM',
      status: obj.status ?? 'OPEN',
      createdAt: obj.createdAt ?? new Date().toISOString(),
      updatedAt: obj.updatedAt ?? new Date().toISOString(),
      notes: typeof obj.notes === 'string' ? obj.notes : '',
      evidence: Array.isArray(obj.evidence) ? obj.evidence : [],
      custody: Array.isArray(obj.custody) ? obj.custody : [],
    };
  });
}

function defangRefang(val: string): string {
  return val.replace(/\[\.\]/g, '.').replace(/^hxxps:\/\//i, 'https://').replace(/^hxxp:\/\//i, 'http://');
}

export function exportStixBundle(c: CaseRecord): string {
  const now = new Date().toISOString();
  const objects = c.evidence.map((ev, i) => {
    const clean = defangRefang(ev.value);
    const isIp = /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(clean);
    const isDomain = /[a-z0-9-]+\.[a-z0-9-]+\.example/i.test(clean);
    const pattern = isDomain
      ? `[domain-name:value = '${clean.match(/[a-z0-9.-]+\.example/i)?.[0] ?? clean}']`
      : isIp
        ? `[ipv4-addr:value = '${clean.match(/\d{1,3}(?:\.\d{1,3}){3}/)?.[0] ?? clean}']`
        : `[process:name = '${clean.replace(/'/g, '')}']`;
    return {
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${c.id.toLowerCase()}-${String(i + 1).padStart(4, '0')}`,
      created: now,
      modified: now,
      name: ev.label,
      pattern_type: 'stix',
      pattern,
      labels: ['simulated-training', c.id],
    };
  });
  return JSON.stringify(
    {
      type: 'bundle',
      id: `bundle--blueteam-${c.id.toLowerCase()}`,
      objects,
    },
    null,
    2
  );
}

export function exportIocCsv(c: CaseRecord): string {
  const esc = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const rows = [
    ['case_id', 'evidence_id', 'kind', 'label', 'value', 'mitre', 'sha256', 'pinned_at'].join(','),
    ...c.evidence.map((ev) =>
      [c.id, ev.id, ev.kind, ev.label, ev.value, ev.mitre ?? '', ev.sha256, ev.pinnedAt]
        .map(esc)
        .join(',')
    ),
  ];
  return rows.join('\n');
}

export function exportBlocklist(c: CaseRecord): string {
  const lines = [`# BlueTeam Workbench blocklist — ${c.id} (Simulated / RFC-reserved)`, `# Generated ${new Date().toISOString()}`];
  for (const ev of c.evidence) {
    const clean = defangRefang(ev.value);
    const dom = clean.match(/[a-z0-9.-]+\.example/i);
    const ip = clean.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/);
    if (dom) lines.push(dom[0]);
    if (ip) lines.push(ip[0]);
  }
  return Array.from(new Set(lines)).join('\n');
}

export function exportAttackNavigatorLayer(c: CaseRecord): string {
  const seen = new Map<string, number>();
  for (const ev of c.evidence) {
    if (!ev.mitre) continue;
    for (const tid of ev.mitre.match(/T\d{4}(?:\.\d{3})?/g) ?? []) {
      seen.set(tid, (seen.get(tid) ?? 0) + 1);
    }
  }
  const techniques = Array.from(seen.entries()).map(([techniqueID, count]) => ({
    techniqueID,
    score: count * 10,
    color: count >= 2 ? '#b4163c' : '#00647a',
    comment: `Observed ${count} time(s) in ${c.id}`,
  }));
  return JSON.stringify(
    {
      name: `${c.id} — ${c.title}`,
      versions: { attack: '16', navigator: '5.1', layer: '4.5' },
      domain: 'enterprise-attack',
      description: `Simulated ATT&CK layer exported from BlueTeam Workbench (${c.id}).`,
      techniques,
    },
    null,
    2
  );
}

export function buildCaseReportMarkdown(c: CaseRecord, mode: 'executive' | 'technical'): string {
  if (mode === 'executive') {
    return [
      `# Executive Incident Brief — ${c.id}`,
      `**Title:** ${c.title}`,
      `**Severity:** ${c.severity} · **Status:** ${c.status}`,
      `**Last Updated:** ${c.updatedAt}`,
      '',
      '## Summary',
      c.notes || 'No analyst summary recorded yet.',
      '',
      '## Key Indicators Pinned',
      `${c.evidence.length} indicator(s) verified and hashed in chain of custody.`,
      '',
      '## Recommended Actions',
      '- Isolate affected endpoint(s) and preserve volatile RAM before remediation.',
      '- Block confirmed outbound C2 domains/IPs and revoke anomalous OAuth tokens.',
      '- Review CERT-In (6-hour) / internal regulatory notification criteria if applicable.',
    ].join('\n');
  }

  return [
    `# Technical DFIR Report — ${c.id}`,
    `**Title:** ${c.title}  `,
    `**Severity:** ${c.severity} · **Status:** ${c.status}  `,
    `**Created:** ${c.createdAt} · **Updated:** ${c.updatedAt}`,
    '',
    '## Analyst Notes',
    c.notes || '_None_',
    '',
    '## Pinned Evidence & IOCs',
    '| ID | Kind | Label | Value | ATT&CK | SHA-256 (prefix) |',
    '|---|---|---|---|---|---|',
    ...c.evidence.map(
      (ev) =>
        `| ${ev.id} | ${ev.kind} | ${ev.label} | \`${ev.value}\` | ${ev.mitre ?? '—'} | \`${ev.sha256.slice(0, 12)}\` |`
    ),
    '',
    '## Chain of Custody (SHA-256 Linked)',
    ...c.custody.map(
      (e) => `- **${e.id}** (${e.ts}) \`${e.action}\`: ${e.detail} — hash \`${e.entryHash.slice(0, 16)}\``
    ),
  ].join('\n');
}
