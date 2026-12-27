import { SIEM_LOGS, type SiemLog } from '../data/incidentData';
import type { RibbonEvent } from '../components/ui/IncidentRibbon';

export type SensorKey = 'egress4443' | 'etlParser' | 'cloudWebhook' | 'ps4104';

export interface SensorState {
  egress4443: boolean;
  etlParser: boolean;
  cloudWebhook: boolean;
  ps4104: boolean;
}

export const DEFAULT_SENSORS: SensorState = {
  egress4443: false,
  etlParser: false,
  cloudWebhook: false,
  ps4104: false,
};

export interface InspectorItem {
  id: string;
  kind: 'event' | 'domain' | 'ip' | 'process' | 'registry' | 'hash';
  title: string;
  subtitle: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  source: string;
  ts?: string;
  raw: string;
  parsed: Array<{ key: string; value: string }>;
  mitre?: string;
  blindReason?: string;
  chefPayload?: string;
  chefHint?: string;
  relatedIds: string[];
  defangedValue?: string;
}

export function defangIoc(val: string): string {
  return val
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

export function isBlindEvent(log: SiemLog, sensors: SensorState): boolean {
  if (log.id === 'NET-104' || log.id === 'NET-105') return !sensors.egress4443;
  if (log.id === 'APP-302' || log.id === 'APP-303' || log.id === 'APP-304') return !sensors.etlParser;
  if (log.id === 'CLD-402' || log.id === 'CLD-403') return !sensors.cloudWebhook;
  if (log.id === 'SYS-202') return !sensors.ps4104;
  return false;
}

export function getBlindReason(log: SiemLog, sensors: SensorState): string | undefined {
  if (!isBlindEvent(log, sensors)) return undefined;
  if (log.id === 'NET-104' || log.id === 'NET-105') {
    return 'TLS/4443 egress inspection was disabled; firewall only blocked legacy TCP/6667.';
  }
  if (log.id === 'APP-302' || log.id === 'APP-303' || log.id === 'APP-304') {
    return 'Raw unstructured app log lacked ETL parsing before SIEM correlation.';
  }
  if (log.id === 'CLD-402' || log.id === 'CLD-403') {
    return 'SaaS API pull lag created a 14-minute ingestion blind spot.';
  }
  if (log.id === 'SYS-202') {
    return 'PowerShell Script Block Logging (EID 4104) was disabled on FIN-WKS-042.';
  }
  return undefined;
}

function getMitreForLog(log: SiemLog): string {
  const txt = `${log.summary} ${log.raw}`.toLowerCase();
  if (txt.includes('encodedcommand') || txt.includes('powershell')) return 'T1059.001 (PowerShell)';
  if (txt.includes('winTelemetrySync'.toLowerCase()) || txt.includes('run')) return 'T1547.001 (Registry Run Keys)';
  if (txt.includes('svch0st') || txt.includes('hollow') || txt.includes('rwx')) return 'T1036.005 / T1055 (Masquerading & Injection)';
  if (txt.includes('4443') || txt.includes('beacon') || txt.includes('cobalt-relay')) return 'T1071.001 (Web C2 Protocol)';
  if (txt.includes('smb') || txt.includes('445')) return 'T1021.002 (SMB Lateral Probe)';
  if (txt.includes('oauth') || txt.includes('token') || log.feed === 'cloud') return 'T1528 (Steal Application Access Token)';
  if (txt.includes('lsass')) return 'T1003.001 (LSASS Memory)';
  if (txt.includes('.lnk')) return 'T1566.001 (Spearphish Attachment)';
  return 'T1082 (Host / Telemetry Context)';
}

function parseKeyValues(raw: string): Array<{ key: string; value: string }> {
  const pairs: Array<{ key: string; value: string }> = [];
  const regex = /([a-zA-Z0-9_]+)=("([^"]*)"|[^\s]+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(raw)) !== null && pairs.length < 12) {
    pairs.push({ key: match[1], value: match[3] ?? match[2] });
  }
  return pairs;
}

export function buildRibbonEvents(sensors: SensorState, incidentResolved: boolean): RibbonEvent[] {
  const sorted = [...SIEM_LOGS].sort((a, b) => a.ts.localeCompare(b.ts));
  return sorted.map((log) => ({
    id: log.id,
    ts: log.ts,
    severity: log.severity,
    summary: log.summary,
    blind: isBlindEvent(log, sensors),
    contained: incidentResolved && (log.severity === 'CRITICAL' || log.severity === 'HIGH'),
  }));
}

export function buildInspectorFromLog(log: SiemLog, sensors: SensorState): InspectorItem {
  const parsed = [
    { key: 'Event ID', value: log.id },
    { key: 'Host', value: log.host },
    { key: 'Source', value: log.source },
    { key: 'Feed', value: log.feed.toUpperCase() },
    ...parseKeyValues(log.raw),
  ];

  const related = SIEM_LOGS.filter(
    (other) =>
      other.id !== log.id &&
      (other.host === log.host ||
        (log.raw.includes('4812') && other.raw.includes('4812')) ||
        (log.raw.includes('198.51.100.42') && other.raw.includes('198.51.100.42')) ||
        (log.raw.includes('cobalt-relay') && other.raw.includes('cobalt-relay')))
  )
    .slice(0, 5)
    .map((x) => x.id);

  const defangTarget = log.raw.includes('sync-edge.cobalt-relay.example')
    ? 'sync-edge.cobalt-relay.example'
    : log.raw.includes('198.51.100.42')
      ? '198.51.100.42'
      : log.raw.includes('203.0.113.77')
        ? '203.0.113.77'
        : log.id;

  return {
    id: log.id,
    kind: 'event',
    title: log.summary,
    subtitle: `${log.id} · ${log.host}`,
    severity: log.severity,
    source: `${log.feed.toUpperCase()} (${log.source})`,
    ts: log.ts,
    raw: log.raw,
    parsed,
    mitre: getMitreForLog(log),
    blindReason: getBlindReason(log, sensors),
    chefPayload: log.chefPayload,
    chefHint: log.chefHint,
    relatedIds: related,
    defangedValue: defangIoc(defangTarget),
  };
}

export const STATIC_IOC_INSPECTORS: Record<string, InspectorItem> = {
  'c2-domain': {
    id: 'IOC-DOMAIN-01',
    kind: 'domain',
    title: 'sync-edge.cobalt-relay.example',
    subtitle: 'Decoded C2 domain (TCP/4443)',
    severity: 'CRITICAL',
    source: 'Simulated IOC · INC-2026-0419',
    raw: 'Domain: sync-edge.cobalt-relay.example\nResolves: 198.51.100.42 (RFC 5737 TEST-NET-2)\nBase64: c3luYy1lZGdlLmNvYmFsdC1yZWxheS5leGFtcGxl\nXOR(0x5A): 29 23 34 39 77 3F 3E 3D 3F 74 39 35 38 3B 36 2E 77 28 3F 36 3B 23 74 3F 22 3B 37 2A 36 3F',
    parsed: [
      { key: 'Defanged', value: 'sync-edge[.]cobalt-relay[.]example' },
      { key: 'Resolved IP', value: '198.51.100.42' },
      { key: 'Port / Proto', value: 'TCP/4443 (TLS beacon, 45s)' },
      { key: 'Classification', value: 'Quasar-style .NET RAT C2' },
    ],
    mitre: 'T1071.001 / T1027 (Encrypted Web C2)',
    chefPayload: 'c3luYy1lZGdlLmNvYmFsdC1yZWxheS5leGFtcGxl',
    chefHint: 'Base64 C2 Domain',
    relatedIds: ['NET-104', 'NET-105', 'APP-302', 'APP-303'],
    defangedValue: 'sync-edge[.]cobalt-relay[.]example',
  },
  'c2-ip': {
    id: 'IOC-IP-01',
    kind: 'ip',
    title: '198.51.100.42:4443',
    subtitle: 'TEST-NET-2 simulated C2 relay',
    severity: 'CRITICAL',
    source: 'Simulated IOC · INC-2026-0419',
    raw: 'IP: 198.51.100.42 (RFC 5737 documentation block TEST-NET-2)\nBlocked attempt: TCP/6667 (DENY)\nSucceeded beacon: TCP/4443 (ALLOW, 184 pkts, 270s)',
    parsed: [
      { key: 'Defanged', value: '198[.]51[.]100[.]42:4443' },
      { key: 'Range', value: 'TEST-NET-2 (RFC 5737)' },
      { key: 'ASN', value: 'ASN-64512 (Simulated)' },
    ],
    mitre: 'T1071.001 (Application Layer Protocol)',
    relatedIds: ['NET-103', 'NET-104', 'NET-105'],
    defangedValue: '198[.]51[.]100[.]42:4443',
  },
  'rat-pid': {
    id: 'IOC-PROC-4812',
    kind: 'process',
    title: 'svch0st_upd.exe (PID 4812)',
    subtitle: 'Masqueraded Quasar-style .NET RAT',
    severity: 'CRITICAL',
    source: 'Simulated Endpoint · FIN-WKS-042',
    raw: 'Path: C:\\Users\\m.patel\\AppData\\Roaming\\Microsoft\\Telemetry\\svch0st_upd.exe\nPID: 4812 | Parent: powershell.exe (3904)\nInjection: PAGE_EXECUTE_READWRITE into explorer.exe (PID 6128)\nMutex: Global\\QL_RAT_2026_MUTEX',
    parsed: [
      { key: 'Process', value: 'svch0st_upd.exe' },
      { key: 'PID / PPID', value: '4812 / 3904' },
      { key: 'Family', value: 'Quasar-style .NET RAT' },
      { key: 'Entropy', value: '7.42 (packed XOR config)' },
    ],
    mitre: 'T1036.005 / T1055 (Masquerading & Injection)',
    relatedIds: ['SYS-203', 'MEM-501', 'MEM-502', 'APP-302'],
    defangedValue: 'svch0st_upd[.]exe (PID 4812)',
  },
  'reg-persist': {
    id: 'IOC-REG-01',
    kind: 'registry',
    title: 'WinTelemetrySync (HKCU Run)',
    subtitle: 'Registry persistence artifact',
    severity: 'HIGH',
    source: 'Simulated Sysmon EID-13 · FIN-WKS-042',
    raw: 'Key: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync\nData: "C:\\Users\\m.patel\\AppData\\Roaming\\Microsoft\\Telemetry\\svch0st_upd.exe" --silent',
    parsed: [
      { key: 'Hive', value: 'HKCU' },
      { key: 'Value Name', value: 'WinTelemetrySync' },
      { key: 'Trigger', value: 'User logon' },
    ],
    mitre: 'T1547.001 (Boot or Logon Autostart)',
    relatedIds: ['SYS-204', 'SYS-203'],
    defangedValue: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WinTelemetrySync',
  },
};

export function isLocalServerLikely(): boolean {
  if (typeof window === 'undefined') return false;
  const proto = window.location.protocol;
  const host = window.location.hostname;
  if (proto === 'file:' || proto === 'content:') return false;
  if (host.endsWith('.github.io')) return false;
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}
