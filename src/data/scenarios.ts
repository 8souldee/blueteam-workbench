import { SIEM_LOGS } from './incidentData';
import type { RawEvent } from '../engine/types';

export interface ScenarioObjective {
  id: string;
  label: string;
  hint: string;
  answerPattern: string;
  points: number;
}

export interface TrainingScenario {
  id: string;
  title: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH';
  summary: string;
  events: RawEvent[];
  objectives: ScenarioObjective[];
  afterActionNotes: string;
}

export const BUILT_IN_SCENARIOS: TrainingScenario[] = [
  {
    id: 'INC-2026-0419',
    title: 'Operation Quiet Ledger — Quasar-style .NET RAT',
    category: 'Endpoint / C2',
    severity: 'CRITICAL',
    summary: 'Spearphish LNK drops encoded PowerShell and a masqueraded svch0st_upd.exe beacon on TCP/4443.',
    events: SIEM_LOGS,
    objectives: [
      { id: 'c2', label: 'Decoded C2 domain', hint: 'Check NET-104 / NET-105 or APP-302 Base64 blob.', answerPattern: 'cobalt-relay\\.example', points: 40 },
      { id: 'pid', label: 'Malicious process or PID', hint: 'Look for masqueraded svchost in SYS-203 or RAM.', answerPattern: 'svch0st|4812', points: 30 },
      { id: 'reg', label: 'Persistence artifact', hint: 'Inspect SYS-204 Run key entry.', answerPattern: 'wintelemetrysync|currentversion\\\\run', points: 30 },
    ],
    afterActionNotes: 'Enable PowerShell ScriptBlock 4104, TLS/4443 egress inspection, structured app ETL, and real-time SaaS webhooks.',
  },
  {
    id: 'INC-2026-0502',
    title: 'Ghost Grant — Phishing to OAuth Token Theft',
    category: 'Cloud / Identity',
    severity: 'HIGH',
    summary: 'Illicit OAuth consent grant steals mail/files read scope across Microsoft 365 without triggering password MFA.',
    events: [
      {
        id: 'CLD-601',
        ts: '2026-12-27T10:02:11Z',
        feed: 'cloud',
        severity: 'MEDIUM',
        host: 'M365-TENANT',
        source: 'entra-signin',
        summary: 'User r.verma clicked consent link for unverified app "DocSync Reader"',
        raw: 'user=r.verma app="DocSync Reader" client_id=0000-demo-oauth scopes="Mail.Read Files.Read.All offline_access" src=198.51.100.88',
      },
      {
        id: 'CLD-602',
        ts: '2026-12-27T10:04:39Z',
        feed: 'cloud',
        severity: 'HIGH',
        host: 'M365-TENANT',
        source: 'oauth-consent',
        summary: 'Delegated OAuth grant approved with offline_access refresh token',
        raw: 'event=ConsentToApp app="DocSync Reader" grant=offline_access risk=HIGH tenant=corp.example',
      },
      {
        id: 'CLD-603',
        ts: '2026-12-27T10:11:04Z',
        feed: 'cloud',
        severity: 'CRITICAL',
        host: 'M365-TENANT',
        source: 'exchange-audit',
        summary: 'Inbox rule created moving security alerts to RSS Feeds folder',
        raw: 'user=r.verma rule="ArchiveAlerts" move_to="RSS Feeds" match="MFA|consent|password" src=203.0.113.55',
      },
      {
        id: 'CLD-604',
        ts: '2026-12-27T10:14:52Z',
        feed: 'cloud',
        severity: 'CRITICAL',
        host: 'M365-TENANT',
        source: 'graph-audit',
        summary: 'Automated Graph API download of 84 HR/Finance documents via stolen token',
        raw: 'user=r.verma client_id=0000-demo-oauth uri="/v1.0/me/drive/root/search" count=84 dst=203.0.113.55',
      },
    ],
    objectives: [
      { id: 'app', label: 'Malicious OAuth app name', hint: 'Check CLD-601 or CLD-602.', answerPattern: 'docsync', points: 40 },
      { id: 'scope', label: 'Persistence OAuth scope', hint: 'Which scope grants long-lived refresh tokens?', answerPattern: 'offline_access', points: 30 },
      { id: 'rule', label: 'Hiding inbox rule name', hint: 'Check CLD-603 exchange-audit log.', answerPattern: 'archivealerts', points: 30 },
    ],
    afterActionNotes: 'Restrict user consent to verified publishers, require admin consent workflow, monitor Mail.Read/offline_access grants, and alert on suspicious inbox rules.',
  },
  {
    id: 'INC-2026-0518',
    title: 'Silent Precursor — Ransomware Staging & Shadow Copy Probe',
    category: 'Ransomware Defense',
    severity: 'CRITICAL',
    summary: 'Exposed VPN appliance lead-in followed by AD discovery, service stop attempts, and vssadmin deletion warning.',
    events: [
      {
        id: 'NET-701',
        ts: '2026-12-28T03:11:02Z',
        feed: 'network',
        severity: 'HIGH',
        host: 'VPN-EDGE-01',
        source: 'sslvpn-auth',
        summary: 'Anomalous admin VPN login from TEST-NET-3 outside change window',
        raw: 'src=203.0.113.91 user=svc_backup action=LOGIN_OK mfa=bypass_legacy',
      },
      {
        id: 'SYS-702',
        ts: '2026-12-28T03:14:28Z',
        feed: 'system',
        severity: 'HIGH',
        host: 'APP-SRV-07',
        source: 'Sysmon:EID-1',
        summary: 'Active Directory reconnaissance executed via built-in nltest/net commands',
        raw: 'host=APP-SRV-07 user=svc_backup cmd="nltest /domain_trusts && net group \\"Domain Admins\\" /domain"',
      },
      {
        id: 'SYS-703',
        ts: '2026-12-28T03:18:45Z',
        feed: 'system',
        severity: 'CRITICAL',
        host: 'APP-SRV-07',
        source: 'WinEvent:7045',
        summary: 'New suspicious remote service installed for backup agent tamper',
        raw: 'service="BackupSyncHelper" binpath="C:\\ProgramData\\tmp_upd.exe" user=SYSTEM',
      },
      {
        id: 'SYS-704',
        ts: '2026-12-28T03:20:09Z',
        feed: 'system',
        severity: 'CRITICAL',
        host: 'APP-SRV-07',
        source: 'Sysmon:EID-1',
        summary: 'Volume Shadow Copy deletion attempt intercepted by EDR policy',
        raw: 'cmd="vssadmin.exe delete shadows /all /quiet" action=BLOCKED pid=5210',
      },
    ],
    objectives: [
      { id: 'acct', label: 'Compromised VPN account', hint: 'Check NET-701.', answerPattern: 'svc_backup', points: 35 },
      { id: 'svc', label: 'Suspicious service name', hint: 'Check SYS-703 WinEvent:7045.', answerPattern: 'backupsynchelper', points: 30 },
      { id: 'vss', label: 'Shadow-copy tamper binary', hint: 'Check SYS-704.', answerPattern: 'vssadmin', points: 35 },
    ],
    afterActionNotes: 'Enforce phishing-resistant MFA on all VPN/backup consoles, keep immutable offline 3-2-1 backups, and alert immediately on vssadmin/wbadmin tampering.',
  },
];

export function validateScenarioJson(jsonText: string): TrainingScenario {
  const obj = JSON.parse(jsonText) as Partial<TrainingScenario>;
  if (!obj.id || !obj.title || !Array.isArray(obj.events) || obj.events.length === 0) {
    throw new Error('Scenario JSON must include id, title, and a non-empty events array.');
  }
  return {
    id: String(obj.id),
    title: String(obj.title),
    category: obj.category ? String(obj.category) : 'Custom',
    severity: obj.severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
    summary: obj.summary ? String(obj.summary) : 'Imported custom scenario.',
    events: obj.events.map((e, i) => ({
      id: String(e.id ?? `EV-${i + 1}`),
      ts: String(e.ts ?? new Date().toISOString()),
      feed: (['network', 'system', 'custom', 'cloud', 'memory'].includes(e.feed) ? e.feed : 'custom') as RawEvent['feed'],
      severity: (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(e.severity) ? e.severity : 'INFO') as RawEvent['severity'],
      host: String(e.host ?? 'HOST-01'),
      source: String(e.source ?? 'imported'),
      summary: String(e.summary ?? 'Imported event'),
      raw: String(e.raw ?? ''),
    })),
    objectives: Array.isArray(obj.objectives) ? obj.objectives : [],
    afterActionNotes: obj.afterActionNotes ? String(obj.afterActionNotes) : 'Review controls and detection rules.',
  };
}
