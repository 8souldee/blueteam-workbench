/**
 * Mirrors backend/parse_logs.py so the SIEM "Parse Custom Logs" toggle
 * transforms messy unstructured app text into SIEM-ready JSON in real time.
 */

export interface ParsedCustomLog {
  schema_version: string;
  ingest_pipeline: string;
  timestamp: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  component: string;
  host: string;
  user: string | null;
  pid: number | null;
  event_type: string;
  encoded_payload: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  raw_message: string;
}

export function parseCustomLogLine(raw: string): ParsedCustomLog {
  const tsMatch = raw.match(/(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)/);
  const sevMatch = raw.match(/\b(CRIT(?:ICAL)?|ERR(?:OR)?|WARN(?:ING)?|ALERT|HIGH|INFO|DEBUG)\b/i);
  const compMatch = raw.match(/\[([A-Za-z0-9_.-]+)\]/);
  const hostMatch = raw.match(/(?:host|node|wkst)[=: ]+([A-Z0-9-]+)/i);
  const userMatch = raw.match(/(?:user|acct|usr)[=: ]+([a-zA-Z0-9._\\-]+)/i);
  const pidMatch = raw.match(/\bpid[=: ]+(\d{2,6})\b/i);
  const ipPortMatch = raw.match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?/);
  const b64Match = raw.match(/\b([A-Za-z0-9+/]{24,}={0,2})\b/);

  const rawSev = (sevMatch?.[1] ?? 'INFO').toUpperCase();
  let severity: ParsedCustomLog['severity'] = 'INFO';
  if (rawSev.startsWith('CRIT') || rawSev === 'ALERT') severity = 'CRITICAL';
  else if (rawSev.startsWith('ERR') || rawSev === 'HIGH') severity = 'HIGH';
  else if (rawSev.startsWith('WARN')) severity = 'MEDIUM';

  let eventType = 'APP_TELEMETRY';
  if (/beacon|outbound|relay|socket|c2/i.test(raw)) eventType = 'SUSPECT_BEACON';
  else if (/oauth|token|auth|login/i.test(raw)) eventType = 'AUTH_EVENT';
  else if (/mutex|inject|hook|payload|blob/i.test(raw)) eventType = 'SUSPECT_ARTIFACT';
  else if (/health|gc|cache|metrics/i.test(raw)) eventType = 'ROUTINE_HEALTH';

  return {
    schema_version: 'ecs-lite/1.0',
    ingest_pipeline: 'nxlog-python-etl',
    timestamp: tsMatch ? tsMatch[1].replace(' ', 'T') : 'unknown',
    severity,
    component: compMatch?.[1] ?? 'custom_app',
    host: hostMatch?.[1] ?? 'FIN-WKS-042',
    user: userMatch?.[1] ?? null,
    pid: pidMatch ? parseInt(pidMatch[1], 10) : null,
    event_type: eventType,
    encoded_payload: b64Match?.[1] ?? null,
    dst_ip: ipPortMatch?.[1] ?? null,
    dst_port: ipPortMatch?.[2] ? parseInt(ipPortMatch[2], 10) : null,
    raw_message: raw.replace(/^.*?(?:->|::|\|)\s*/, '').trim(),
  };
}
